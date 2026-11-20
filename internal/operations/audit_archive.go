package operations

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/adminaudit"
	"github.com/sidimohammedbouabdallah22-eng/Jiro/internal/eventstore"
)

// ErrArchiveUncertain means publication may already be visible. Keep services
// stopped and retry with the SAME destination; never restore an old account set.
var ErrArchiveUncertain = errors.New("audit archive publication needs confirmation; keep services stopped and retry the same destination")

// AuditArchiveManifest binds immutable source bytes, receiver acknowledgement and
// the successor genesis. No exporter-lifetime cursor authorizes local deletion.
type AuditArchiveManifest struct {
	Format            int                 `json:"format"`
	ID                string              `json:"id"`
	Policy            string              `json:"policy"`
	ActiveJournal     string              `json:"active_journal"`
	Created           time.Time           `json:"created"`
	Journal           Member              `json:"journal"`
	Successor         Member              `json:"successor"`
	Metadata          adminaudit.Metadata `json:"metadata"`
	SourceID          string              `json:"source_id"`
	DestinationSHA256 string              `json:"destination_sha256"`
	Acknowledged      uint64              `json:"acknowledged_records"`
	AcknowledgedAt    time.Time           `json:"acknowledged_at"`
}

type AuditArchiveReport struct {
	Archive          string               `json:"archive"`
	Manifest         AuditArchiveManifest `json:"manifest"`
	ArchivePublished bool                 `json:"archive_published"`
	ActiveReplaced   bool                 `json:"active_replaced"`
	AlreadyActive    bool                 `json:"already_active"`
	Durable          bool                 `json:"durable"`
}

type archiveIO struct {
	syncDir    func(string) error
	publish    func(string, string) error
	replace    func(string, string) error
	owner      func(*os.File, os.FileInfo) error
	leaseOwner func(*os.File, os.FileInfo) error
	phase      func(string) error
}

func syncAuditDirectory(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}
func realArchiveIO() archiveIO {
	return archiveIO{syncDir: syncAuditDirectory, publish: publishDirectory, replace: os.Rename, owner: preserveAuditOwner, leaseOwner: preserveAuditLeaseOwner, phase: func(string) error { return nil }}
}

// ArchiveAudit is explicit Linux stopped-service maintenance. All archived bytes
// remain local, and a freshly acknowledged complete replay precedes activation.
func ArchiveAudit(ctx context.Context, policy, journal, destination string, options eventstore.ExportOptions) (AuditArchiveReport, error) {
	if runtime.GOOS != "linux" {
		return AuditArchiveReport{}, errors.New("durable audit rotation is qualified on Linux only")
	}
	return archiveAudit(ctx, policy, journal, destination, options, realArchiveIO())
}

func archiveAudit(ctx context.Context, policy, journal, destination string, options eventstore.ExportOptions, disk archiveIO) (report AuditArchiveReport, err error) {
	if err = options.Validate(); err != nil {
		return report, err
	}
	if options.URL == "" || len(options.Token) < 32 {
		return report, errors.New("audit archival requires a receiver and credential of at least 32 characters")
	}
	paths, err := normalized(Paths{Policy: policy, Audit: journal})
	if err != nil {
		return report, err
	}
	if paths.Audit == "" {
		return report, errors.New("an existing audit journal is required")
	}
	destination, err = absolute(destination)
	if err != nil || destination == "" {
		return report, errors.New("a new archive destination is required")
	}
	// Resolve parent aliases before deciding publication paths and manifest identity.
	parent, err := filepath.EvalSymlinks(filepath.Dir(destination))
	if err != nil {
		return report, err
	}
	destination = filepath.Join(parent, filepath.Base(destination))
	report.Archive = destination
	if inside(paths.Policy+".history", destination) {
		return report, errors.New("archive must not be placed inside policy history")
	}
	info, err := os.Stat(parent)
	if err != nil || !info.IsDir() {
		return report, errors.New("archive parent must be an existing directory")
	}
	for _, path := range []string{paths.Policy, paths.Audit} {
		if err = prepareAuditLease(path, disk); err != nil {
			return report, err
		}
	}
	release, err := acquire(Paths{Policy: paths.Policy, Audit: paths.Audit})
	if err != nil {
		return report, err
	}
	defer release()
	// The stable journal lease remains held across replacement; no unlocked gap.
	if _, e := os.Lstat(destination); e == nil {
		report.Manifest, err = VerifyAuditArchive(ctx, destination)
		if err != nil {
			return report, err
		}
		if report.Manifest.Policy != paths.Policy || report.Manifest.ActiveJournal != paths.Audit {
			return report, errors.New("archive belongs to a different policy or journal")
		}
		sum := sha256.Sum256([]byte(options.URL))
		if hex.EncodeToString(sum[:]) != report.Manifest.DestinationSHA256 {
			return report, errors.New("archive receiver differs from the prepared destination")
		}
	} else if !errors.Is(e, os.ErrNotExist) {
		return report, e
	} else {
		report.Manifest, err = prepareAuditArchive(ctx, paths, destination, options, disk)
		if err != nil {
			return report, err
		}
	}
	report.ArchivePublished = true
	// Re-sync prepared publication on every retry before touching the active name.
	if err = disk.syncDir(destination); err == nil {
		err = disk.syncDir(parent)
	}
	if err != nil {
		return report, fmt.Errorf("%w: archive directory sync: %v", ErrArchiveUncertain, err)
	}
	if err = disk.phase("archive-published"); err != nil {
		return report, err
	}
	m := report.Manifest
	current, err := adminaudit.Inspect(paths.Audit)
	if err != nil {
		return report, err
	}
	first, err := auditFirst(paths.Audit)
	if err != nil {
		return report, err
	}
	seed, err := os.ReadFile(filepath.Join(destination, "successor.jsonl"))
	if err != nil {
		return report, err
	}
	if first.Operation == "audit.archive.continued" && first.Correlation == m.ID {
		// A successor may have accumulated new mutations since a killed invocation.
		// Verify its whole chain and exact seed prefix; never replace that suffix.
		f, e := os.Open(paths.Audit)
		if e != nil {
			return report, e
		}
		prefix := make([]byte, len(seed))
		_, e = io.ReadFull(f, prefix)
		f.Close()
		if e != nil || !bytes.Equal(prefix, seed) || current.Records < 1 {
			return report, errors.New("active successor does not match the prepared archive")
		}
		report.ActiveReplaced = true
		report.AlreadyActive = true
	} else {
		sum, size, e := hashFile(ctx, paths.Audit)
		if e != nil {
			return report, e
		}
		if sum != m.Journal.SHA256 || size != m.Journal.Size || current != m.Metadata {
			return report, errors.New("active journal changed since archival; never overwrite it with the prepared successor")
		}
		info, e := os.Lstat(paths.Audit)
		if e != nil {
			return report, e
		}
		temp, e := os.CreateTemp(filepath.Dir(paths.Audit), ".jiro-audit-successor-*.next")
		if e != nil {
			return report, e
		}
		name := temp.Name()
		defer os.Remove(name)
		_, e = temp.Write(seed)
		if e == nil {
			e = disk.owner(temp, info)
		}
		if e == nil {
			e = temp.Sync()
		}
		e = errors.Join(e, temp.Close())
		if e != nil {
			return report, e
		}
		if e = ctx.Err(); e != nil {
			return report, e
		}
		if e = disk.phase("before-replace"); e != nil {
			return report, e
		}
		if e = disk.replace(name, paths.Audit); e != nil {
			return report, fmt.Errorf("%w: replace active journal: %v", ErrArchiveUncertain, e)
		}
		report.ActiveReplaced = true
		if e = disk.phase("after-replace"); e != nil {
			return report, fmt.Errorf("%w: %v", ErrArchiveUncertain, e)
		}
	}
	if err = disk.syncDir(filepath.Dir(paths.Audit)); err != nil {
		return report, fmt.Errorf("%w: active directory sync: %v", ErrArchiveUncertain, err)
	}
	report.Durable = true
	if err = disk.phase("active-durable"); err != nil {
		return report, err
	}
	return report, nil
}

func prepareAuditArchive(ctx context.Context, p Paths, destination string, options eventstore.ExportOptions, disk archiveIO) (m AuditArchiveManifest, err error) {
	metadata, err := adminaudit.Inspect(p.Audit)
	if err != nil {
		return m, err
	}
	if metadata.Records == 0 {
		return m, errors.New("empty journals do not need archival")
	}
	stage, err := os.MkdirTemp(filepath.Dir(destination), ".jiro-audit-archive-")
	if err != nil {
		return m, err
	}
	defer os.RemoveAll(stage) // Only our private, locally-created staging tree.
	if err = secureDirectory(stage); err != nil {
		return m, err
	}
	m.Journal, err = copyArchivedJournal(ctx, p.Audit, stage)
	if err != nil {
		return m, err
	}
	// Replay this exact immutable copy, not an in-memory live exporter counter.
	delivered, err := ReplayAudit(ctx, filepath.Join(stage, "journal.jsonl"), options)
	if err != nil {
		return m, err
	}
	if delivered.SourceID == "" || delivered.Acknowledged != metadata.Records || delivered.Pending != 0 {
		return m, errors.New("receiver did not acknowledge the complete archived journal")
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return m, err
	}
	destinationHash := sha256.Sum256([]byte(options.URL))
	m.Format = 1
	m.ID = hex.EncodeToString(nonce[:])
	m.Policy = p.Policy
	m.ActiveJournal = p.Audit
	m.Created = time.Now().UTC()
	m.Metadata = metadata
	m.SourceID = delivered.SourceID
	m.DestinationSHA256 = hex.EncodeToString(destinationHash[:])
	m.Acknowledged = delivered.Acknowledged
	m.AcknowledgedAt = delivered.LastSuccess
	seed := filepath.Join(stage, "successor.jsonl")
	j, err := adminaudit.Open(seed)
	if err != nil {
		return m, err
	}
	_, err = j.Append(adminaudit.Record{Operation: "audit.archive.continued", Actor: "maintenance", Outcome: "success", Correlation: m.ID, Resource: metadata.LastHash})
	if err == nil && metadata.ExportDestinationSHA256 != "" {
		_, err = j.Append(adminaudit.Record{Operation: "audit.export.bound", Actor: "service", Outcome: "success", Resource: metadata.ExportDestinationSHA256})
	}
	err = errors.Join(err, j.Close())
	if err != nil {
		return m, err
	}
	sum, size, err := hashFile(ctx, seed)
	if err != nil {
		return m, err
	}
	m.Successor = Member{Path: "successor.jsonl", Role: "audit-successor", Size: size, SHA256: sum}
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return m, err
	}
	f, err := os.OpenFile(filepath.Join(stage, "manifest.json"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return m, err
	}
	_, err = f.Write(append(data, '\n'))
	if err == nil {
		err = f.Sync()
	}
	err = errors.Join(err, f.Close())
	if err != nil {
		return m, err
	}
	if _, err = VerifyAuditArchive(ctx, stage); err != nil {
		return m, err
	}
	if err = disk.syncDir(stage); err != nil {
		return m, err
	}
	if err = ctx.Err(); err != nil {
		return m, err
	}
	if err = disk.publish(stage, destination); err != nil {
		return m, fmt.Errorf("%w: archive publication: %v", ErrArchiveUncertain, err)
	}
	return m, nil
}

func auditFirst(path string) (adminaudit.Record, error) {
	var record adminaudit.Record
	f, err := os.Open(path)
	if err != nil {
		return record, err
	}
	defer f.Close()
	decoder := json.NewDecoder(io.LimitReader(f, adminaudit.MaxRecordBytes))
	err = decoder.Decode(&record)
	return record, err
}
func validDigest(s string, n int) bool {
	b, e := hex.DecodeString(s)
	return e == nil && len(b) == n && len(s) == 2*n
}

// VerifyAuditArchive validates retained bytes and receipt identity. It does not
// claim the receiver still exists, nor permit deletion of this archive.
func VerifyAuditArchive(ctx context.Context, root string) (m AuditArchiveManifest, err error) {
	info, err := os.Lstat(root)
	if err != nil {
		return m, err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return m, errors.New("archive must be a real directory")
	}
	path := filepath.Join(root, "manifest.json")
	if err = regular(path, 64<<10); err != nil {
		return m, err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return m, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err = dec.Decode(&m); err != nil {
		return m, err
	}
	var extra any
	if dec.Decode(&extra) != io.EOF {
		return m, errors.New("trailing archive manifest data")
	}
	if m.Format != 1 || !validDigest(m.ID, 16) || !filepath.IsAbs(m.Policy) || !filepath.IsAbs(m.ActiveJournal) || m.Created.IsZero() || m.AcknowledgedAt.IsZero() || !validDigest(m.SourceID, 16) || !validDigest(m.DestinationSHA256, 32) || m.Acknowledged != m.Metadata.Records || m.Metadata.Records == 0 || m.Journal.Path != "journal.jsonl" || m.Journal.Role != "audit" || m.Successor.Path != "successor.jsonl" || m.Successor.Role != "audit-successor" {
		return m, errors.New("invalid audit archive manifest")
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		return m, err
	}
	for _, entry := range entries {
		switch entry.Name() {
		case "manifest.json", "journal.jsonl", "successor.jsonl":
		case "journal.jsonl.lock", "successor.jsonl.lock":
			i, e := entry.Info()
			if e != nil || !i.Mode().IsRegular() || i.Size() != 0 {
				return m, errors.New("invalid archive lease file")
			}
		default:
			return m, errors.New("unexpected audit archive member")
		}
	}
	for _, member := range []Member{m.Journal, m.Successor} {
		limit := adminaudit.MaxBytes
		if member.Path == "successor.jsonl" {
			limit = 2 * adminaudit.MaxRecordBytes
		}
		file := filepath.Join(root, member.Path)
		if err = regular(file, limit); err != nil {
			return m, err
		}
		sum, size, e := hashFile(ctx, file)
		if e != nil {
			return m, e
		}
		if sum != member.SHA256 || size != member.Size || size < 1 {
			return m, errors.New("audit archive member checksum or size mismatch")
		}
	}
	metadata, err := adminaudit.Inspect(filepath.Join(root, "journal.jsonl"))
	if err != nil || metadata != m.Metadata {
		return m, errors.New("audit archive journal metadata mismatch")
	}
	first, err := auditFirst(filepath.Join(root, "journal.jsonl"))
	if err != nil || first.Hash[:32] != m.SourceID {
		return m, errors.New("audit archive source identity mismatch")
	}
	if metadata.ExportDestinationSHA256 != "" && metadata.ExportDestinationSHA256 != m.DestinationSHA256 {
		return m, errors.New("audit archive destination binding mismatch")
	}
	next, err := adminaudit.Inspect(filepath.Join(root, "successor.jsonl"))
	if err != nil {
		return m, err
	}
	first, err = auditFirst(filepath.Join(root, "successor.jsonl"))
	want := uint64(1)
	if metadata.ExportDestinationSHA256 != "" {
		want++
	}
	if err != nil || next.Records != want || next.ExportDestinationSHA256 != metadata.ExportDestinationSHA256 || first.Operation != "audit.archive.continued" || first.Actor != "maintenance" || first.Outcome != "success" || first.Correlation != m.ID || first.Resource != metadata.LastHash {
		return m, errors.New("audit archive successor linkage mismatch")
	}
	return m, nil
}

func copyArchivedJournal(ctx context.Context, source, stage string) (Member, error) {
	member := Member{Path: "journal.jsonl", Role: "audit"}
	if err := regular(source, adminaudit.MaxBytes); err != nil {
		return member, err
	}
	input, err := os.Open(source)
	if err != nil {
		return member, err
	}
	defer input.Close()
	path := filepath.Join(stage, member.Path)
	output, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return member, err
	}
	_, err = copyContext(ctx, output, input, adminaudit.MaxBytes)
	if err == nil {
		err = output.Sync()
	}
	err = errors.Join(err, output.Close())
	if err != nil {
		return member, err
	}
	member.SHA256, member.Size, err = hashFile(ctx, path)
	if err != nil {
		return member, err
	}
	original, size, err := hashFile(ctx, source)
	if err != nil {
		return member, err
	}
	if original != member.SHA256 || size != member.Size {
		return member, errors.New("audit source changed during archival")
	}
	return member, nil
}

// A root maintenance command may be the first writer after restore. New lease
// files must be usable by the state owner when the service resumes. Existing
// leases retain both inode and owner; never unlink them to work around a lock.
func prepareAuditLease(path string, disk archiveIO) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path+".lock", os.O_CREATE|os.O_EXCL|os.O_RDWR, 0600)
	if errors.Is(err, os.ErrExist) {
		return regular(path+".lock", 0)
	}
	if err != nil {
		return err
	}
	err = disk.leaseOwner(file, info)
	if err == nil {
		err = file.Sync()
	}
	err = errors.Join(err, file.Close())
	if err != nil {
		return err
	}
	return disk.syncDir(filepath.Dir(path))
}
