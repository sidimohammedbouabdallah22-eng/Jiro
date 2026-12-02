package gateway

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// The active JSON file is the commit point. Immutable snapshots are prepared
// before that atomic rename. Only its parent chain is committed history; orphan
// snapshots left by failed writes or crashes are never displayed or restored.
// A process-held file lock enforces one writer per policy path.
const maxPolicySnapshots = 1000

type Revision struct {
	Revision     uint64    `json:"revision"`
	Parent       uint64    `json:"parent_revision"`
	RestoredFrom uint64    `json:"restored_from,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	Actor        string    `json:"actor"`
	Reason       string    `json:"reason"`
	SHA256       string    `json:"sha256"`
}
type PolicySnapshot struct {
	Revision
	Config Config `json:"config"`
}

func policyDigest(c Config) string {
	b, _ := json.Marshal(c.clone())
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
func (g *Gateway) snapshotPath(revision uint64) string {
	return filepath.Join(g.historyDir, fmt.Sprintf("%020d.json", revision))
}

func (g *Gateway) readSnapshot(revision uint64) (PolicySnapshot, error) {
	var s PolicySnapshot
	read := readHistoryBytes
	if g.historyRead != nil {
		read = g.historyRead
	}
	b, err := read(g.snapshotPath(revision))
	if err != nil {
		return s, err
	}
	if len(b) > 256<<10 {
		return s, errors.New("policy snapshot exceeds size limit")
	}
	if err = json.Unmarshal(b, &s); err != nil {
		return s, err
	}
	if s.Revision.Revision != revision || s.Config.Revision != revision || s.Parent >= revision || s.SHA256 != policyDigest(s.Config) {
		return s, errors.New("policy snapshot integrity check failed")
	}
	if err = s.Config.Validate(); err != nil {
		return s, err
	}
	return s, nil
}

func (g *Gateway) nextRevision() (uint64, error) {
	entries, err := os.ReadDir(g.historyDir)
	if err != nil {
		return 0, err
	}
	count := 0
	var largest uint64
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") {
			continue
		}
		n, err := strconv.ParseUint(strings.TrimSuffix(entry.Name(), ".json"), 10, 64)
		if err != nil {
			continue
		}
		count++
		if n > largest {
			largest = n
		}
	}
	if count >= maxPolicySnapshots {
		return 0, errors.New("policy snapshot limit reached (1000); a supported history migration is required before further updates")
	}
	if largest == ^uint64(0) {
		return 0, errors.New("policy revision exhausted")
	}
	return largest + 1, nil
}

func (g *Gateway) prepareSnapshot(c Config, parent, restoredFrom uint64, actor, reason string) error {
	s := PolicySnapshot{Revision: Revision{Revision: c.Revision, Parent: parent, RestoredFrom: restoredFrom, CreatedAt: time.Now().UTC(), Actor: actor, Reason: reason, SHA256: policyDigest(c)}, Config: c.clone()}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	if len(b) > 256<<10 {
		return errors.New("policy snapshot exceeds 256 KiB")
	}
	// O_EXCL prevents overwriting historical revisions. Partial files from a
	// crash remain unreachable and their numbers are not reused.
	f, err := os.OpenFile(g.snapshotPath(c.Revision), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	if err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return g.syncPolicyDir(g.historyDir)
}

func (g *Gateway) initializeHistory(c Config, missing bool) error {
	if err := ensurePolicyDirectory(g.historyDir, g.syncPolicyDir); err != nil {
		return err
	}
	if err := g.syncPolicyDir(g.historyDir); err != nil {
		return fmt.Errorf("sync policy directories: %w", err)
	}
	if err := g.syncPolicyDir(filepath.Dir(g.path)); err != nil {
		return fmt.Errorf("sync active policy parent: %w", err)
	}
	entries, err := os.ReadDir(g.historyDir)
	if err != nil {
		return err
	}
	if missing && len(entries) > 0 {
		return errors.New("active policy file is missing but history exists; restore the active policy instead of booting defaults")
	}
	s, err := g.readSnapshot(c.Revision)
	if errors.Is(err, os.ErrNotExist) && len(entries) == 0 {
		return g.prepareSnapshot(c, 0, 0, "bootstrap", "Imported initial policy")
	}
	if err != nil {
		return fmt.Errorf("read active policy history: %w", err)
	}
	if s.SHA256 != policyDigest(c) {
		return errors.New("active policy differs from its recorded revision; restore the recorded file or use the management API for changes")
	}
	for depth := 1; s.Parent != 0; depth++ {
		if depth >= maxPolicySnapshots {
			return errors.New("policy history exceeds supported depth")
		}
		s, err = g.readSnapshot(s.Parent)
		if err != nil {
			return fmt.Errorf("read policy ancestor: %w", err)
		}
	}
	return nil
}

// Verification never trusts cached decoded policies. A view is pinned to the
// immutable runtime captured at request start; all its ancestors are checked.
var errHistoryBusy = errors.New("another policy history verification is in progress; retry")

func (g *Gateway) walkHistory(view *runtime, visit func(PolicySnapshot)) error {
	if g.policyUncertain.Load() {
		return ErrPolicyPublicationUncertain
	}
	if !g.historyScan.TryLock() {
		return errHistoryBusy
	}
	defer g.historyScan.Unlock()
	if g.policyUncertain.Load() {
		return ErrPolicyPublicationUncertain
	}
	revision := view.config.Revision
	anchor := policyDigest(view.config)
	for depth := 0; revision != 0; depth++ {
		if depth >= maxPolicySnapshots {
			return errors.New("policy history exceeds supported depth")
		}
		snapshot, err := g.readSnapshot(revision)
		if err != nil {
			return err
		}
		if depth == 0 && snapshot.SHA256 != anchor {
			return errors.New("active policy differs from its recorded revision")
		}
		visit(snapshot)
		revision = snapshot.Parent
	}
	if g.policyUncertain.Load() {
		return ErrPolicyPublicationUncertain
	}
	return nil
}

func (g *Gateway) History() ([]Revision, error) {
	view := g.active.Load()
	history := []Revision{}
	err := g.walkHistory(view, func(s PolicySnapshot) { history = append(history, s.Revision) })
	if err != nil {
		return nil, err
	}
	return history, nil
}
func (g *Gateway) Snapshot(revision uint64) (PolicySnapshot, error) {
	return g.snapshotForView(g.active.Load(), revision)
}
func (g *Gateway) snapshotForView(view *runtime, revision uint64) (PolicySnapshot, error) {
	var selected PolicySnapshot
	found := false
	err := g.walkHistory(view, func(s PolicySnapshot) {
		if s.Revision.Revision == revision {
			selected = s
			found = true
		}
	})
	if err != nil {
		return PolicySnapshot{}, err
	}
	if !found {
		return PolicySnapshot{}, errors.New("revision is not in committed policy history")
	}
	return selected, nil
}

func (g *Gateway) Rollback(expected, target uint64, actor, reason string) (Config, error) {
	// Fast admission avoids a costly scan when another mutation is already busy.
	if !g.update.TryLock() {
		return Config{}, errors.New("another policy operation is in progress; retry")
	}
	view := g.active.Load()
	uncertain := g.policyUncertain.Load()
	g.update.Unlock()
	if uncertain {
		return Config{}, ErrPolicyPublicationUncertain
	}
	if expected != view.config.Revision {
		return Config{}, errors.New("configuration changed; reload before saving")
	}
	if strings.TrimSpace(reason) == "" {
		return Config{}, errors.New("a rollback reason is required")
	}
	snapshot, err := g.snapshotForView(view, target)
	if err != nil {
		return Config{}, err
	}
	// Verification releases the mutation lock. Recheck the captured runtime before
	// building or persisting anything so concurrent changes cannot be overwritten.
	if !g.update.TryLock() {
		return Config{}, errors.New("another policy operation is in progress; retry")
	}
	defer g.update.Unlock()
	if g.policyUncertain.Load() {
		return Config{}, ErrPolicyPublicationUncertain
	}
	if g.active.Load() != view {
		return Config{}, errors.New("configuration changed; reload before saving")
	}
	c := snapshot.Config.clone()
	c.Revision = expected
	return g.applyLocked(c, false, actor, reason, target, false)
}

func readHistoryBytes(path string) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() || before.Size() > 256<<10 {
		return nil, errors.New("policy snapshot must be a regular file of at most 256 KiB")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() || !os.SameFile(before, info) || info.Size() > 256<<10 {
		return nil, errors.New("policy snapshot changed or exceeds size limit")
	}
	data := make([]byte, int(info.Size())+1)
	n, err := io.ReadFull(f, data)
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		return nil, err
	}
	if int64(n) != info.Size() {
		return nil, errors.New("policy snapshot changed size while reading")
	}
	return data[:n], nil
}
