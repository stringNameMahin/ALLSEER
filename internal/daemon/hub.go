package daemon

import (
	"sync"

	"github.com/stringNameMahin/ALLSEER/internal/ipc"
	"github.com/stringNameMahin/ALLSEER/pkg/decision"
)

// maxStreamsPerUID bounds one user's open decision streams. Root is not bound.
const maxStreamsPerUID = 8

// hub fans decisions out to stream subscribers. A subscriber that falls behind
// is dropped: the stream drops, the pipeline does not.
//
// publish runs on the dispatch goroutine, so it only compares fields: the
// decision's owner is looked up once, and no per-subscriber check takes a
// lock.
type hub struct {
	mu      sync.Mutex
	next    int
	subs    map[int]*subscriber
	byUID   map[uint32]int
	dropped uint64
}

type subscriber struct {
	ch      chan decision.Decision
	uid     uint32
	root    bool
	session string
	closed  bool
}

func newHub() *hub { return &hub{subs: map[int]*subscriber{}, byUID: map[uint32]int{}} }

// subscribe adds a subscriber for peer. sid limits it to one session the
// caller was already authorized for; empty means every session peer owns.
func (h *hub) subscribe(peer ipc.Peer, sid string) (int, <-chan decision.Decision, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if !peer.Root() && h.byUID[peer.UID] >= maxStreamsPerUID {
		return 0, nil, ipc.Errorf(ipc.ErrCodeBusy,
			"uid %d already has %d decision streams open", peer.UID, maxStreamsPerUID)
	}
	h.next++
	s := &subscriber{ch: make(chan decision.Decision, 1024), uid: peer.UID, root: peer.Root(), session: sid}
	h.subs[h.next] = s
	if !s.root {
		h.byUID[s.uid]++
	}
	return h.next, s.ch, nil
}

func (h *hub) unsubscribe(id int) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if s, ok := h.subs[id]; ok {
		h.remove(id, s)
	}
}

// remove forgets a subscriber and closes its channel. Caller holds mu.
func (h *hub) remove(id int, s *subscriber) {
	delete(h.subs, id)
	if !s.root {
		if h.byUID[s.uid]--; h.byUID[s.uid] <= 0 {
			delete(h.byUID, s.uid)
		}
	}
	if !s.closed {
		s.closed = true
		close(s.ch)
	}
}

// publish delivers d to the subscribers allowed to see it. owner is the UID
// of d's session; known is false when the session has no owner on record, and
// then only root sees it.
func (h *hub) publish(d decision.Decision, owner uint32, known bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for id, s := range h.subs {
		if s.session != "" {
			if s.session != d.SessionID {
				continue
			}
		} else if !s.root && (!known || s.uid != owner) {
			continue
		}
		select {
		case s.ch <- d:
		default:
			h.dropped++
			h.remove(id, s)
		}
	}
}

// droppedCount returns how many subscribers were dropped for falling behind.
func (h *hub) droppedCount() uint64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.dropped
}

func (h *hub) closeAll() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for id, s := range h.subs {
		h.remove(id, s)
	}
}
