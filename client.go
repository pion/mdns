// SPDX-FileCopyrightText: 2026 The Pion community <https://pion.ly>
// SPDX-License-Identifier: MIT

package mdns

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/pion/logging"
	"golang.org/x/net/dns/dnsmessage"
)

// qClassUnicastResponse is the bit flag for the unicast-response bit in the
// Question Section qclass field (RFC 6762, Section 18.12).
const qClassUnicastResponse = 1 << 15

var (
	errFailedToDecodeAddrFromAResource    = errors.New("failed to decode netip.Addr from A type Resource")
	errFailedToDecodeAddrFromAAAAResource = errors.New("failed to decode netip.Addr from AAAA type Resource")
	errUnhandledAnswerHeaderType          = errors.New("header for Answer had unhandled type")
)

// messageContext carries metadata about a received mDNS packet.
type messageContext struct {
	// source is the address the packet was received from.
	source *net.UDPAddr
	// ifIndex is the interface index the packet was received on (-1 if unknown).
	ifIndex int
	// pktDst is the destination address of the packet (for unicast detection).
	pktDst net.IP
	// timestamp is when the packet was received.
	timestamp time.Time
}

// questionWriter is the interface for sending DNS questions.
type questionWriter interface {
	writeQuestion(b []byte)
}

// client handles mDNS client operations (querying).
type client struct {
	log     logging.LeveledLogger
	name    string
	handler *answerHandler
	writer  questionWriter
	hasIPv4 bool
	hasIPv6 bool
}

// newClient creates a new mDNS client.
func newClient(
	log logging.LeveledLogger,
	name string,
	writer questionWriter,
	hasIPv4, hasIPv6 bool,
	recordCache *cache,
) *client {
	return &client{
		log:     log,
		name:    name,
		handler: newAnswerHandler(log, name, recordCache),
		writer:  writer,
		hasIPv4: hasIPv4,
		hasIPv6: hasIPv6,
	}
}

// sendQuestion sends mDNS queries for the given name.
func (c *client) sendQuestion(name string) {
	packedName, err := dnsmessage.NewName(name)
	if err != nil {
		c.log.Warnf("[%s] failed to construct mDNS packet %v", c.name, err)

		return
	}

	// Limit queries to the available address families.
	var types []dnsmessage.Type
	if c.hasIPv4 {
		types = append(types, dnsmessage.TypeA)
	}
	if c.hasIPv6 {
		types = append(types, dnsmessage.TypeAAAA)
	}

	// Chromium responders reject queries with multiple questions or the
	// unicast-response bit set. Send each question separately with plain IN.
	// https://chromium.googlesource.com/chromium/src/+/684d13ecf02435a8920a41283e442c6e1a13e5b4/net/dns/dns_query.cc#217
	// https://chromium.googlesource.com/chromium/src/+/684d13ecf02435a8920a41283e442c6e1a13e5b4/net/dns/dns_query.cc#228
	for _, recordType := range types {
		msg := dnsmessage.Message{
			Questions: []dnsmessage.Question{{
				Type:  recordType,
				Class: dnsmessage.ClassINET,
				Name:  packedName,
			}},
		}
		rawQuery, err := msg.Pack()
		if err != nil {
			c.log.Warnf("[%s] failed to construct mDNS packet %v", c.name, err)

			return
		}

		c.writer.writeQuestion(rawQuery)
	}
}

// sendBrowseQuestion sends a PTR query for a DNS-SD service type.
func (c *client) sendBrowseQuestion(serviceName string) {
	packedName, err := dnsmessage.NewName(serviceName)
	if err != nil {
		c.log.Warnf("[%s] failed to construct browse query name %v", c.name, err)

		return
	}

	msg := dnsmessage.Message{
		Header: dnsmessage.Header{},
		Questions: []dnsmessage.Question{
			{
				Type:  dnsmessage.TypePTR,
				Class: dnsmessage.ClassINET,
				Name:  packedName,
			},
		},
	}

	rawQuery, err := msg.Pack()
	if err != nil {
		c.log.Warnf("[%s] failed to pack browse query %v", c.name, err)

		return
	}

	c.writer.writeQuestion(rawQuery)
}

// sendEnumerateQuestion sends a PTR query for the service type enumeration
// meta-query (RFC 6763 §9).
func (c *client) sendEnumerateQuestion(domain string) {
	name := serviceTypeEnumerationName + "." + domain + "."
	packedName, err := dnsmessage.NewName(name)
	if err != nil {
		c.log.Warnf("[%s] failed to construct enumerate query name %v", c.name, err)

		return
	}

	msg := dnsmessage.Message{
		Header: dnsmessage.Header{},
		Questions: []dnsmessage.Question{
			{
				Type:  dnsmessage.TypePTR,
				Class: dnsmessage.ClassINET,
				Name:  packedName,
			},
		},
	}

	rawQuery, err := msg.Pack()
	if err != nil {
		c.log.Warnf("[%s] failed to pack enumerate query %v", c.name, err)

		return
	}

	c.writer.writeQuestion(rawQuery)
}

// answerHandler processes incoming mDNS answers (client role).
// It matches answers against registered queries and delivers results.
// It also processes answers for active browse and enumerate sessions.
type answerHandler struct {
	mu                sync.RWMutex
	queries           []*query
	browseSessions    []*browseSession
	enumerateSessions []*enumerateSession
	log               logging.LeveledLogger
	name              string
	cache             *cache
}

// newAnswerHandler creates a new answerHandler.
func newAnswerHandler(log logging.LeveledLogger, name string, recordCache *cache) *answerHandler {
	return &answerHandler{
		log:   log,
		name:  name,
		cache: recordCache,
	}
}

// registerQuery adds a query to be matched against incoming answers.
// Returns the query so it can be unregistered later.
func (h *answerHandler) registerQuery(nameWithSuffix string, resultChan chan queryResult) *query {
	q := &query{
		nameWithSuffix:  nameWithSuffix,
		queryResultChan: resultChan,
	}
	h.mu.Lock()
	h.queries = append(h.queries, q)
	h.mu.Unlock()

	return q
}

// unregisterQuery removes a query from the handler.
func (h *answerHandler) unregisterQuery(q *query) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := len(h.queries) - 1; i >= 0; i-- {
		if h.queries[i] == q {
			h.queries = append(h.queries[:i], h.queries[i+1:]...)
		}
	}
}

// registerBrowseSession adds a browse session to be matched against incoming answers.
func (h *answerHandler) registerBrowseSession(session *browseSession) {
	h.mu.Lock()
	h.browseSessions = append(h.browseSessions, session)
	h.mu.Unlock()
}

// unregisterBrowseSession removes a browse session from the handler.
func (h *answerHandler) unregisterBrowseSession(session *browseSession) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := len(h.browseSessions) - 1; i >= 0; i-- {
		if h.browseSessions[i] == session {
			h.browseSessions = append(h.browseSessions[:i], h.browseSessions[i+1:]...)
		}
	}
}

// registerEnumerateSession adds an enumerate session to be matched against incoming answers.
func (h *answerHandler) registerEnumerateSession(session *enumerateSession) {
	h.mu.Lock()
	h.enumerateSessions = append(h.enumerateSessions, session)
	h.mu.Unlock()
}

// unregisterEnumerateSession removes an enumerate session from the handler.
func (h *answerHandler) unregisterEnumerateSession(session *enumerateSession) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i := len(h.enumerateSessions) - 1; i >= 0; i-- {
		if h.enumerateSessions[i] == session {
			h.enumerateSessions = append(h.enumerateSessions[:i], h.enumerateSessions[i+1:]...)
		}
	}
}

// monitoredCacheKeys returns cache keys for all actively-monitored records
// across browse and enumerate sessions.
func (h *answerHandler) monitoredCacheKeys() []cacheKey {
	h.mu.RLock()
	browseSessions := make([]*browseSession, len(h.browseSessions))
	copy(browseSessions, h.browseSessions)
	enumerateSessions := make([]*enumerateSession, len(h.enumerateSessions))
	copy(enumerateSessions, h.enumerateSessions)
	h.mu.RUnlock()

	var keys []cacheKey

	for _, session := range browseSessions {
		keys = append(keys, session.monitoredCacheKeys()...)
	}

	for _, session := range enumerateSessions {
		keys = append(keys, session.monitoredCacheKeys()...)
	}

	return keys
}

// handleExpired forwards resources that expired out of the record cache
// to active browse sessions so they can emit ServiceRemoved events.
func (h *answerHandler) handleExpired(expired []dnsmessage.Resource) {
	h.mu.RLock()
	browseSessions := make([]*browseSession, len(h.browseSessions))
	copy(browseSessions, h.browseSessions)
	h.mu.RUnlock()

	for _, res := range expired {
		for _, session := range browseSessions {
			session.handleExpired(res)
		}
	}
}

// handle processes a DNS message containing answers.
// It matches answers against registered name queries, active browse sessions,
// and active enumerate sessions.
//
//nolint:cyclop,gocognit
func (h *answerHandler) handle(ctx *messageContext, msg *dnsmessage.Message) {
	h.mu.RLock()
	queries := make([]*query, len(h.queries))
	copy(queries, h.queries)
	browseSessions := make([]*browseSession, len(h.browseSessions))
	copy(browseSessions, h.browseSessions)
	enumerateSessions := make([]*enumerateSession, len(h.enumerateSessions))
	copy(enumerateSessions, h.enumerateSessions)
	h.mu.RUnlock()

	// Process all records (Answers + Additionals) for browse and enumerate sessions.
	allRecords := make([]dnsmessage.Resource, 0, len(msg.Answers)+len(msg.Additionals))
	allRecords = append(allRecords, msg.Answers...)
	allRecords = append(allRecords, msg.Additionals...)

	// Process evictions in record order, even when a later record in
	// this message displaces an earlier one. Evicting a PTR for space
	// does not mean the service left the network.
	for _, answer := range allRecords {
		evicted := h.cache.insert(answer, ctx.timestamp)
		for _, session := range browseSessions {
			if evicted != nil && (evicted.Header.Type == dnsmessage.TypeA || evicted.Header.Type == dnsmessage.TypeAAAA) {
				session.handleExpired(*evicted)
			}
			session.processRecord(answer, ctx.source.Zone)
		}

		// Match against enumerate sessions (PTR only).
		for _, session := range enumerateSessions {
			session.processRecord(answer)
		}
	}

	// Match A/AAAA answers against registered name queries (existing behavior).
	for _, answer := range msg.Answers {
		if answer.Header.Type != dnsmessage.TypeA && answer.Header.Type != dnsmessage.TypeAAAA {
			continue
		}

		var answered []*query
		for _, q := range queries {
			queryCopy := q
			if !strings.EqualFold(queryCopy.nameWithSuffix, answer.Header.Name.String()) {
				continue
			}

			addr, err := addrFromAnswer(answer)
			if err != nil {
				h.log.Warnf("[%s] failed to parse mDNS answer %v", h.name, err)

				continue
			}

			resultAddr := *addr
			// DNS records don't contain IPv6 zones.
			// Trust that link-local addresses are from the source's interface.
			resultAddr = addrWithOptionalZone(resultAddr, ctx.source.Zone)

			select {
			case queryCopy.queryResultChan <- queryResult{answer.Header, resultAddr}:
				answered = append(answered, queryCopy)
			default:
			}
		}

		// Remove answered queries.
		h.mu.Lock()
		for queryIdx := len(h.queries) - 1; queryIdx >= 0; queryIdx-- {
			for answerIdx := len(answered) - 1; answerIdx >= 0; answerIdx-- {
				if h.queries[queryIdx] == answered[answerIdx] {
					h.queries = append(h.queries[:queryIdx], h.queries[queryIdx+1:]...)
					answered = append(answered[:answerIdx], answered[answerIdx+1:]...)

					break
				}
			}
		}
		h.mu.Unlock()
	}
}

// pendingInstance tracks a partially-resolved DNS-SD service instance.
// A browse session collects PTR → SRV + TXT → A/AAAA records before emitting
// a complete ServiceEvent.
type pendingInstance struct {
	instance string // from PTR rdata
	service  string
	domain   string
	host     string
	port     uint16
	priority uint16
	weight   uint16
	text     []TXTEntry
	addrs    []netip.Addr
	hasSRV   bool
	hasTXT   bool
}

// isComplete returns true when all required records have been resolved.
func (p *pendingInstance) isComplete() bool {
	return p.hasSRV && p.hasTXT && len(p.addrs) > 0
}

// toServiceEvent converts a complete pending instance to a ServiceEvent.
func (p *pendingInstance) toServiceEvent() ServiceEvent {
	return ServiceEvent{
		Instance: ServiceInstance{
			Instance: p.instance,
			Service:  p.service,
			Domain:   p.domain,
			Host:     p.host,
			Port:     p.port,
			Priority: p.priority,
			Weight:   p.weight,
			Text:     p.text,
		},
		Addr:  p.addrs[len(p.addrs)-1],
		Addrs: p.addrs,
	}
}

// browseSession tracks the state of an active Browse call.
type browseSession struct {
	serviceType string // e.g. "_http._tcp"
	domain      string // e.g. "local"
	emit        func(ServiceEvent)
	seen        map[string]ServiceEvent     // last event delivered for each instance
	pending     map[string]*pendingInstance // instances being assembled
	active      map[string]*pendingInstance // instances already emitted
	mu          sync.Mutex
	done        chan struct{}
	cancel      context.CancelFunc
}

// newBrowseSession creates a new browse session.
func newBrowseSession(ctx context.Context, serviceType string, emit func(ServiceEvent)) *browseSession {
	sessionCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})

	go func() {
		<-sessionCtx.Done()
		close(done)
	}()

	return &browseSession{
		serviceType: serviceType,
		domain:      "local",
		emit:        emit,
		seen:        make(map[string]ServiceEvent),
		pending:     make(map[string]*pendingInstance),
		active:      make(map[string]*pendingInstance),
		done:        done,
		cancel:      cancel,
	}
}

// serviceName returns the fully-qualified browse query name.
func (bs *browseSession) serviceName() string {
	return bs.serviceType + "." + bs.domain + "."
}

// monitoredCacheKeys returns cache keys for records this browse session
// is actively monitoring: the PTR for the service type, plus SRV/TXT/A/AAAA
// keys for pending and already-emitted instances. Keeping emitted
// instances monitored means their records are refreshed while the
// service is alive (RFC 6762 §5.2) and expire when it is gone, which
// drives ServiceRemoved events.
func (bs *browseSession) monitoredCacheKeys() []cacheKey {
	bs.mu.Lock()
	defer bs.mu.Unlock()

	svcName := strings.ToLower(bs.serviceType + "." + bs.domain + ".")

	keys := []cacheKey{
		{name: svcName, rrType: dnsmessage.TypePTR, rrClass: dnsmessage.ClassINET},
	}

	for _, inst := range bs.pending {
		keys = append(keys, bs.instanceCacheKeys(inst)...)
	}

	for _, inst := range bs.active {
		keys = append(keys, bs.instanceCacheKeys(inst)...)
	}

	return keys
}

// instanceCacheKeys returns cache keys for a pending service instance.
func (bs *browseSession) instanceCacheKeys(inst *pendingInstance) []cacheKey {
	var keys []cacheKey

	instanceName := strings.ToLower(
		escapeInstanceName(inst.instance) + "." + inst.service + "." + inst.domain + ".",
	)
	keys = append(keys,
		cacheKey{name: instanceName, rrType: dnsmessage.TypeSRV, rrClass: dnsmessage.ClassINET},
		cacheKey{name: instanceName, rrType: dnsmessage.TypeTXT, rrClass: dnsmessage.ClassINET},
	)

	if inst.host != "" {
		hostName := strings.ToLower(inst.host)
		keys = append(keys,
			cacheKey{name: hostName, rrType: dnsmessage.TypeA, rrClass: dnsmessage.ClassINET},
			cacheKey{name: hostName, rrType: dnsmessage.TypeAAAA, rrClass: dnsmessage.ClassINET},
		)
	}

	return keys
}

// processRecord updates the browse session with a received DNS resource record.
func (bs *browseSession) processRecord(answer dnsmessage.Resource, zone string) {
	bs.mu.Lock()
	defer bs.mu.Unlock()

	switch answer.Header.Type {
	case dnsmessage.TypePTR:
		bs.handlePTRRecord(answer)
	case dnsmessage.TypeSRV:
		bs.handleSRVRecord(answer)
	case dnsmessage.TypeTXT:
		bs.handleTXTRecord(answer)
	case dnsmessage.TypeA, dnsmessage.TypeAAAA:
		bs.handleAddressRecord(answer, zone)
	default:
	}
}

// handlePTRRecord processes a PTR answer for this browse session.
// Goodbye PTRs (TTL=0, RFC 6762 §10.1) are skipped: they must not start
// resolving a new instance, and removal of a known instance is driven
// by cache expiry (handleExpired), not by the goodbye itself.
func (bs *browseSession) handlePTRRecord(answer dnsmessage.Resource) {
	if answer.Header.TTL == 0 {
		return
	}

	target, err := parsePTRTarget(answer.Body)
	if err != nil {
		return
	}

	instance, service, domain, err := parseServiceInstanceName(target)
	if err != nil {
		return
	}

	// An already-emitted instance keeps being tracked in bs.active; a
	// repeated PTR must not restart its assembly.
	if _, emitted := bs.active[instance]; emitted {
		return
	}

	if _, exists := bs.pending[instance]; !exists {
		bs.pending[instance] = &pendingInstance{
			instance: instance,
			service:  service,
			domain:   domain,
		}
	}
}

// handleSRVRecord processes an SRV answer.
func (bs *browseSession) handleSRVRecord(answer dnsmessage.Resource) {
	target, port, priority, weight, err := parseSRVData(answer.Body)
	if err != nil {
		return
	}

	inst := bs.findTrackedByInstanceName(answer.Header.Name.String())
	if inst == nil {
		return
	}

	if !strings.EqualFold(inst.host, target) {
		inst.addrs = nil
	}
	inst.host = target
	inst.port = port
	inst.priority = priority
	inst.weight = weight
	inst.hasSRV = true

	bs.tryEmit(inst)
}

// handleTXTRecord processes a TXT answer.
func (bs *browseSession) handleTXTRecord(answer dnsmessage.Resource) {
	txts, err := parseTXTData(answer.Body)
	if err != nil {
		return
	}

	inst := bs.findTrackedByInstanceName(answer.Header.Name.String())
	if inst == nil {
		return
	}

	inst.text = decodeTXTRecordStrings(txts)
	inst.hasTXT = true

	bs.tryEmit(inst)
}

// handleAddressRecord processes an A or AAAA answer.
func (bs *browseSession) handleAddressRecord(answer dnsmessage.Resource, zone string) {
	// Goodbyes take effect only when the cache grace period expires.
	if answer.Header.TTL == 0 {
		return
	}
	addr, err := addrFromAnswer(answer)
	if err != nil {
		return
	}
	result := addrWithOptionalZone(*addr, zone)
	bs.updateHostAddresses(answer.Header.Name.String(), func(addrs []netip.Addr) []netip.Addr {
		// A single cached link-local address may have multiple interface zones.
		if len(addrs) >= maxCacheEntries || slices.Contains(addrs, result) {
			return addrs
		}

		return append(addrs, result)
	})
}

// updateHostAddresses keeps the discovery order stable across refreshes.
// Visit active instances first: tryEmit can move a pending instance to active.
func (bs *browseSession) updateHostAddresses(host string, update func([]netip.Addr) []netip.Addr) {
	for _, instances := range []map[string]*pendingInstance{bs.active, bs.pending} {
		for _, inst := range instances {
			if !inst.hasSRV || !strings.EqualFold(inst.host, host) {
				continue
			}
			before := len(inst.addrs)
			inst.addrs = update(inst.addrs)
			if len(inst.addrs) != before {
				bs.tryEmit(inst)
			}
		}
	}
}

// findTrackedByInstanceName finds a pending or already-emitted instance
// matching the given FQDN. Active instances are included so that records
// arriving after the first emit are folded into the tracked state and can
// raise a ServiceUpdated event.
func (bs *browseSession) findTrackedByInstanceName(name string) *pendingInstance {
	for _, insts := range []map[string]*pendingInstance{bs.pending, bs.active} {
		for _, inst := range insts {
			fqdn := inst.instance
			if inst.service != "" {
				fqdn = escapeInstanceName(inst.instance) + "." + inst.service + "." + inst.domain + "."
			}
			if strings.EqualFold(fqdn, name) {
				return inst
			}
		}
	}

	return nil
}

// tryEmit fires the callback when a complete instance is first resolved
// (ServiceAdded) or when a monitored instance's records change
// (ServiceUpdated). Emitted instances move from pending to active so
// their records stay monitored and a later disappearance can be
// reported.
func (bs *browseSession) tryEmit(inst *pendingInstance) {
	if !inst.isComplete() {
		return
	}

	evt := inst.toServiceEvent()

	// bs.seen holds the last event delivered for this instance, snapshotted
	// by value: inst is mutated in place by later records, so the previous
	// state cannot be re-derived from it.
	previous, seen := bs.seen[inst.instance]
	if seen && serviceEventsEqual(previous, evt) {
		return
	}
	if seen {
		evt.Type = ServiceUpdated
	} else {
		evt.Type = ServiceAdded
	}

	bs.active[inst.instance] = inst
	delete(bs.pending, inst.instance)

	bs.seen[inst.instance] = cloneServiceEvent(evt)
	bs.emit(cloneServiceEvent(evt))
}

// Address expiry changes the set of usable addresses. Only PTR expiry
// removes an instance, even when its last address expires.
func (bs *browseSession) handleExpired(res dnsmessage.Resource) {
	if res.Header.Type == dnsmessage.TypeA || res.Header.Type == dnsmessage.TypeAAAA {
		addr, err := addrFromAnswer(res)
		if err != nil {
			return
		}
		bs.mu.Lock()
		defer bs.mu.Unlock()
		bs.updateHostAddresses(res.Header.Name.String(), func(addrs []netip.Addr) []netip.Addr {
			// Cached DNS records carry no interface zone.
			return slices.DeleteFunc(addrs, func(a netip.Addr) bool {
				return a.WithZone("") == *addr
			})
		})

		return
	}
	if res.Header.Type != dnsmessage.TypePTR {
		return
	}

	if !strings.EqualFold(res.Header.Name.String(), bs.serviceName()) {
		return
	}

	target, err := parsePTRTarget(res.Body)
	if err != nil {
		return
	}

	instance, _, _, err := parseServiceInstanceName(target)
	if err != nil {
		return
	}

	bs.mu.Lock()
	defer bs.mu.Unlock()

	bs.removeInstanceLocked(instance)
}

// removeInstanceLocked drops the named instance (case-insensitive) and
// emits ServiceRemoved if it had been reported. The bs.seen entry is
// dropped too, so an instance that comes back is reported as
// ServiceAdded rather than ServiceUpdated. Caller must hold bs.mu.
func (bs *browseSession) removeInstanceLocked(instance string) {
	for name := range bs.pending {
		if strings.EqualFold(name, instance) {
			delete(bs.pending, name)
		}
	}

	for name := range bs.active {
		if !strings.EqualFold(name, instance) {
			continue
		}

		delete(bs.active, name)

		// The last delivered event is the authoritative "last known
		// state" for the removal payload.
		evt, seen := bs.seen[name]
		delete(bs.seen, name)
		if !seen {
			continue
		}

		evt.Type = ServiceRemoved
		bs.emit(cloneServiceEvent(evt))
	}
}

func serviceEventsEqual(a, b ServiceEvent) bool {
	return a.Addr == b.Addr && slices.Equal(a.Addrs, b.Addrs) &&
		a.Instance.Instance == b.Instance.Instance &&
		a.Instance.Service == b.Instance.Service &&
		a.Instance.Domain == b.Instance.Domain &&
		a.Instance.Host == b.Instance.Host &&
		a.Instance.Port == b.Instance.Port &&
		a.Instance.Priority == b.Instance.Priority &&
		a.Instance.Weight == b.Instance.Weight &&
		txtEntriesEqual(a.Instance.Text, b.Instance.Text)
}

func cloneServiceEvent(evt ServiceEvent) ServiceEvent {
	cloned := evt
	cloned.Addrs = slices.Clone(evt.Addrs)
	cloned.Instance.Text = cloneTXTEntries(evt.Instance.Text)

	return cloned
}

// enumerateSession tracks the state of an active EnumerateServiceTypes call.
type enumerateSession struct {
	domain string
	emit   func(string)
	seen   map[string]bool
	mu     sync.Mutex
	done   chan struct{}
	cancel context.CancelFunc
}

// newEnumerateSession creates a new enumerate session.
func newEnumerateSession(ctx context.Context, emit func(string)) *enumerateSession {
	sessionCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})

	go func() {
		<-sessionCtx.Done()
		close(done)
	}()

	return &enumerateSession{
		domain: "local",
		emit:   emit,
		seen:   make(map[string]bool),
		done:   done,
		cancel: cancel,
	}
}

// monitoredCacheKeys returns the cache key for the service type enumeration
// meta-query PTR record.
func (es *enumerateSession) monitoredCacheKeys() []cacheKey {
	name := strings.ToLower(serviceTypeEnumerationName + "." + es.domain + ".")

	return []cacheKey{
		{name: name, rrType: dnsmessage.TypePTR, rrClass: dnsmessage.ClassINET},
	}
}

// processRecord handles a PTR answer for the service type enumeration meta-query.
func (es *enumerateSession) processRecord(answer dnsmessage.Resource) {
	if answer.Header.Type != dnsmessage.TypePTR {
		return
	}

	target, err := parsePTRTarget(answer.Body)
	if err != nil {
		return
	}

	// Target is like "_http._tcp.local." — extract the service type.
	target = strings.TrimSuffix(target, ".")
	parts := strings.SplitN(target, ".", 3)
	if len(parts) < 2 {
		return
	}
	serviceType := parts[0] + "." + parts[1]

	es.mu.Lock()
	defer es.mu.Unlock()

	if es.seen[serviceType] {
		return
	}
	es.seen[serviceType] = true

	es.emit(serviceType)
}

// maxRefreshQuestionsPerMessage caps how many questions are packed into a
// single refresh query message to stay well under the mDNS packet limit.
const maxRefreshQuestionsPerMessage = 10

// sendRefreshQuestions sends multicast DNS questions for the given cache
// keys, batching multiple questions per message (RFC 6762 §7.2). Used to
// refresh actively-monitored cache entries per RFC 6762 §5.2.
func (c *client) sendRefreshQuestions(keys []cacheKey) {
	questions := make([]dnsmessage.Question, 0, len(keys))

	for _, key := range keys {
		packedName, err := dnsmessage.NewName(key.name)
		if err != nil {
			c.log.Warnf("[%s] failed to construct refresh query name %v", c.name, err)

			continue
		}

		questions = append(questions, dnsmessage.Question{
			Type:  key.rrType,
			Class: dnsmessage.ClassINET,
			Name:  packedName,
		})
	}

	for start := 0; start < len(questions); start += maxRefreshQuestionsPerMessage {
		end := min(start+maxRefreshQuestionsPerMessage, len(questions))
		msg := dnsmessage.Message{Questions: questions[start:end]}

		rawQuery, err := msg.Pack()
		if err != nil {
			c.log.Warnf("[%s] failed to pack refresh query %v", c.name, err)

			continue
		}

		c.writer.writeQuestion(rawQuery)
	}
}

func addrFromAnswer(answer dnsmessage.Resource) (*netip.Addr, error) {
	switch answer.Header.Type {
	case dnsmessage.TypeA:
		if a, ok := answer.Body.(*dnsmessage.AResource); ok {
			addr, ok := netip.AddrFromSlice(a.A[:])
			if ok {
				addr = addr.Unmap() // do not want 4-in-6

				return &addr, nil
			}
		}

		return nil, errFailedToDecodeAddrFromAResource
	case dnsmessage.TypeAAAA:
		if a, ok := answer.Body.(*dnsmessage.AAAAResource); ok {
			addr, ok := netip.AddrFromSlice(a.AAAA[:])
			if ok {
				return &addr, nil
			}
		}

		return nil, errFailedToDecodeAddrFromAAAAResource
	default:
		return nil, errUnhandledAnswerHeaderType
	}
}
