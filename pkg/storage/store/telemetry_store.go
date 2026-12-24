package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/nullism/bqb"

	"github.com/elee1766/shepherd/pkg/model"
)

// TelemetryStore manages telemetry.db: leases, discovered devices, DNS query log, TSDB rollups, and alerts.
type TelemetryStore struct {
	db   *sql.DB
	path string
}

func (s *TelemetryStore) Close() error { return s.db.Close() }
func (s *TelemetryStore) Path() string { return s.path }

// SizeBytes returns the approximate disk size of telemetry.db (+ WAL) in bytes.
func (s *TelemetryStore) SizeBytes() int64 {
	if s.path == "" || s.path == ":memory:" {
		return 0
	}
	var total int64
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if fi, err := os.Stat(s.path + suffix); err == nil {
			total += fi.Size()
		}
	}
	return total
}

// Compact checkpoints the WAL and runs VACUUM on telemetry.db, returning disk sizes before and after.
func (s *TelemetryStore) Compact(ctx context.Context) (beforeBytes, afterBytes int64, err error) {
	beforeBytes = s.SizeBytes()
	if _, err = s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return beforeBytes, s.SizeBytes(), fmt.Errorf("wal_checkpoint: %w", err)
	}
	if _, err = s.db.ExecContext(ctx, `VACUUM`); err != nil {
		return beforeBytes, s.SizeBytes(), fmt.Errorf("vacuum: %w", err)
	}
	if _, err = s.db.ExecContext(ctx, `PRAGMA wal_checkpoint(TRUNCATE)`); err != nil {
		return beforeBytes, s.SizeBytes(), fmt.Errorf("post-vacuum wal_checkpoint: %w", err)
	}
	afterBytes = s.SizeBytes()
	return beforeBytes, afterBytes, nil
}

// --- Leases ---

func (s *TelemetryStore) UpsertLease(ctx context.Context, l model.Lease) error {
	isStatic := 0
	if l.IsStatic {
		isStatic = 1
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO leases (id, family, network_id, ip, mac, duid, hostname, device_id, pool_name, is_static, acquired_at, expires_at, state)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(ip) DO UPDATE SET
			id = excluded.id,
			family = excluded.family,
			network_id = excluded.network_id,
			mac = excluded.mac,
			duid = excluded.duid,
			hostname = excluded.hostname,
			device_id = excluded.device_id,
			pool_name = excluded.pool_name,
			is_static = excluded.is_static,
			acquired_at = excluded.acquired_at,
			expires_at = excluded.expires_at,
			state = excluded.state
	`, l.ID, l.Family, l.NetworkID, l.IP, strings.ToLower(l.MAC), l.DUID, l.Hostname, l.DeviceID, l.PoolName,
		isStatic, l.AcquiredAt.UTC().Format(time.RFC3339Nano), l.ExpiresAt.UTC().Format(time.RFC3339Nano), l.State)
	return err
}

func (s *TelemetryStore) ListLeases(ctx context.Context, family int, activeOnly bool) ([]model.Lease, error) {
	where := bqb.Optional("WHERE")
	if family == 4 || family == 6 {
		where.And("family = ?", family)
	}
	if activeOnly {
		where.And("state = ?", "active")
	}
	query, args, err := bqb.New(`SELECT id, family, network_id, ip, mac, duid, hostname, device_id, pool_name, is_static, acquired_at, expires_at, state FROM leases`).
		Space("?", where).
		Space("ORDER BY network_id, ip").
		ToSql()
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.Lease{}
	for rows.Next() {
		var l model.Lease
		var isStatic int
		var acq, exp string
		if err := rows.Scan(&l.ID, &l.Family, &l.NetworkID, &l.IP, &l.MAC, &l.DUID, &l.Hostname, &l.DeviceID, &l.PoolName, &isStatic, &acq, &exp, &l.State); err != nil {
			return nil, err
		}
		l.IsStatic = isStatic != 0
		l.AcquiredAt, _ = time.Parse(time.RFC3339Nano, acq)
		l.ExpiresAt, _ = time.Parse(time.RFC3339Nano, exp)
		out = append(out, l)
	}
	return out, rows.Err()
}

func (s *TelemetryStore) GetLeaseByIP(ctx context.Context, ip string) (*model.Lease, error) {
	var l model.Lease
	var isStatic int
	var acq, exp string
	err := s.db.QueryRowContext(ctx, `
		SELECT id, family, network_id, ip, mac, duid, hostname, device_id, pool_name, is_static, acquired_at, expires_at, state
		FROM leases WHERE ip = ?
	`, strings.TrimSpace(ip)).Scan(
		&l.ID, &l.Family, &l.NetworkID, &l.IP, &l.MAC, &l.DUID, &l.Hostname, &l.DeviceID, &l.PoolName, &isStatic, &acq, &exp, &l.State,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	l.IsStatic = isStatic != 0
	l.AcquiredAt, _ = time.Parse(time.RFC3339Nano, acq)
	l.ExpiresAt, _ = time.Parse(time.RFC3339Nano, exp)
	return &l, nil
}

func (s *TelemetryStore) DeleteLeaseByIP(ctx context.Context, ip string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM leases WHERE ip = ?`, ip)
	return err
}

func (s *TelemetryStore) MarkLeaseState(ctx context.Context, ip, state string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE leases SET state = ? WHERE ip = ?`, state, ip)
	return err
}

// --- Discovered Devices ---

func (s *TelemetryStore) UpsertDiscovered(ctx context.Context, d model.DiscoveredDevice) error {
	online := 0
	if d.Online {
		online = 1
	}
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO discovered_devices (mac, vendor, last_ipv4, last_ipv6, observed_hostname, fingerprint, network_id, interface, first_seen, last_seen, online, device_id)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(mac) DO UPDATE SET
			vendor = CASE WHEN excluded.vendor != '' THEN excluded.vendor ELSE discovered_devices.vendor END,
			last_ipv4 = CASE WHEN excluded.last_ipv4 != '' THEN excluded.last_ipv4 ELSE discovered_devices.last_ipv4 END,
			last_ipv6 = CASE WHEN excluded.last_ipv6 != '' THEN excluded.last_ipv6 ELSE discovered_devices.last_ipv6 END,
			observed_hostname = CASE WHEN excluded.observed_hostname != '' THEN excluded.observed_hostname ELSE discovered_devices.observed_hostname END,
			fingerprint = CASE WHEN excluded.fingerprint != '' THEN excluded.fingerprint ELSE discovered_devices.fingerprint END,
			network_id = CASE WHEN excluded.network_id != '' THEN excluded.network_id ELSE discovered_devices.network_id END,
			interface = CASE WHEN excluded.interface != '' THEN excluded.interface ELSE discovered_devices.interface END,
			last_seen = excluded.last_seen,
			online = excluded.online,
			device_id = CASE WHEN excluded.device_id != '' THEN excluded.device_id ELSE discovered_devices.device_id END
	`, strings.ToLower(d.MAC), d.Vendor, d.LastIPv4, d.LastIPv6, d.ObservedHostname, d.Fingerprint, d.NetworkID, d.Interface,
		d.FirstSeen.UTC().Format(time.RFC3339Nano), d.LastSeen.UTC().Format(time.RFC3339Nano), online, d.DeviceID)
	return err
}

func (s *TelemetryStore) GetDiscovered(ctx context.Context, mac string) (*model.DiscoveredDevice, error) {
	var d model.DiscoveredDevice
	var first, last string
	var online int
	err := s.db.QueryRowContext(ctx, `
		SELECT mac, vendor, last_ipv4, last_ipv6, observed_hostname, fingerprint, network_id, interface, first_seen, last_seen, online, device_id
		FROM discovered_devices WHERE mac = ?
	`, strings.ToLower(mac)).Scan(&d.MAC, &d.Vendor, &d.LastIPv4, &d.LastIPv6, &d.ObservedHostname, &d.Fingerprint, &d.NetworkID, &d.Interface, &first, &last, &online, &d.DeviceID)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	d.FirstSeen, _ = time.Parse(time.RFC3339Nano, first)
	d.LastSeen, _ = time.Parse(time.RFC3339Nano, last)
	d.Online = online != 0
	return &d, nil
}

func (s *TelemetryStore) ListDiscovered(ctx context.Context) ([]model.DiscoveredDevice, error) {
	rows, err := s.db.QueryContext(ctx, `
		SELECT mac, vendor, last_ipv4, last_ipv6, observed_hostname, fingerprint, network_id, interface, first_seen, last_seen, online, device_id
		FROM discovered_devices ORDER BY last_seen DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.DiscoveredDevice{}
	for rows.Next() {
		var d model.DiscoveredDevice
		var first, last string
		var online int
		if err := rows.Scan(&d.MAC, &d.Vendor, &d.LastIPv4, &d.LastIPv6, &d.ObservedHostname, &d.Fingerprint, &d.NetworkID, &d.Interface, &first, &last, &online, &d.DeviceID); err != nil {
			return nil, err
		}
		d.FirstSeen, _ = time.Parse(time.RFC3339Nano, first)
		d.LastSeen, _ = time.Parse(time.RFC3339Nano, last)
		d.Online = online != 0
		out = append(out, d)
	}
	return out, rows.Err()
}

func (s *TelemetryStore) LinkDiscoveredToDevice(ctx context.Context, mac, deviceID string) error {
	_, err := s.db.ExecContext(ctx, `UPDATE discovered_devices SET device_id = ? WHERE mac = ?`, deviceID, strings.ToLower(mac))
	return err
}

// --- DNS Query Log ---

func (s *TelemetryStore) InsertDNSQueries(ctx context.Context, entries []model.DNSQueryEntry) error {
	if len(entries) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO dns_queries (ts, client_ip, device_id, device_name, domain, qtype, protocol, action, rule, upstream, rcode, answer, duration_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`)
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	defer stmt.Close()
	for _, e := range entries {
		if _, err := stmt.ExecContext(ctx, e.Timestamp.UTC().UnixMilli(), e.ClientIP, e.DeviceID, e.DeviceName,
			e.Domain, e.QType, e.Protocol, e.Action, e.Rule, e.Upstream, e.RCode, e.Answer, e.DurationMs); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

type DNSQueryFilter struct {
	ClientIP string
	DeviceID string
	Domain   string
	Action   string
	Limit    int
	Offset   int
}

func (s *TelemetryStore) QueryDNSLog(ctx context.Context, f DNSQueryFilter) ([]model.DNSQueryEntry, error) {
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 100
	}
	where := bqb.Optional("WHERE")
	if f.ClientIP != "" {
		where.And("client_ip = ?", f.ClientIP)
	}
	if f.DeviceID != "" {
		where.And("device_id = ?", f.DeviceID)
	}
	if f.Domain != "" {
		where.And("domain LIKE ?", "%"+f.Domain+"%")
	}
	if f.Action != "" {
		where.And("action = ?", f.Action)
	}
	q, args, err := bqb.New(`SELECT id, ts, client_ip, device_id, device_name, domain, qtype, protocol, action, rule, upstream, rcode, answer, duration_ms FROM dns_queries`).
		Space("?", where).
		Space("ORDER BY id DESC LIMIT ? OFFSET ?", f.Limit, f.Offset).
		ToSql()
	if err != nil {
		return nil, err
	}

	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.DNSQueryEntry{}
	for rows.Next() {
		var e model.DNSQueryEntry
		var tsMs int64
		if err := rows.Scan(&e.ID, &tsMs, &e.ClientIP, &e.DeviceID, &e.DeviceName, &e.Domain, &e.QType, &e.Protocol, &e.Action, &e.Rule, &e.Upstream, &e.RCode, &e.Answer, &e.DurationMs); err != nil {
			return nil, err
		}
		e.Timestamp = time.UnixMilli(tsMs).UTC()
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *TelemetryStore) PruneDNSLog(ctx context.Context, maxAge time.Duration, maxRows int) error {
	if maxAge > 0 {
		cutoff := time.Now().UTC().Add(-maxAge).UnixMilli()
		if _, err := s.db.ExecContext(ctx, `DELETE FROM dns_queries WHERE ts < ?`, cutoff); err != nil {
			return err
		}
	}
	if maxRows > 0 {
		_, err := s.db.ExecContext(ctx, `
			DELETE FROM dns_queries WHERE id <= (
				SELECT id FROM dns_queries ORDER BY id DESC LIMIT 1 OFFSET ?
			)
		`, maxRows)
		if err != nil {
			return err
		}
	}
	return nil
}

// --- Metrics TSDB ---

func metricsTable(resolution string) (string, error) {
	switch resolution {
	case "10s":
		return "metrics_10s", nil
	case "1m":
		return "metrics_1m", nil
	case "1h":
		return "metrics_1h", nil
	default:
		return "", fmt.Errorf("invalid metric resolution %q", resolution)
	}
}

func (s *TelemetryStore) InsertMetrics(ctx context.Context, resolution string, points []model.MetricPoint) error {
	if len(points) == 0 {
		return nil
	}
	table, err := metricsTable(resolution)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	stmt, err := tx.PrepareContext(ctx, fmt.Sprintf(`
		INSERT INTO %s (ts, series, label, value) VALUES (?, ?, ?, ?)
		ON CONFLICT(series, label, ts) DO UPDATE SET value = excluded.value
	`, table))
	if err != nil {
		_ = tx.Rollback()
		return err
	}
	defer stmt.Close()
	for _, p := range points {
		if _, err := stmt.ExecContext(ctx, p.Timestamp.UTC().Unix(), p.Series, p.Label, p.Value); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

func (s *TelemetryStore) QueryMetrics(ctx context.Context, resolution, series, label string, from, to time.Time) ([]model.MetricPoint, error) {
	table, err := metricsTable(resolution)
	if err != nil {
		return nil, err
	}
	where := bqb.Optional("WHERE").
		And("series = ?", series).
		And("ts >= ?", from.UTC().Unix()).
		And("ts <= ?", to.UTC().Unix())
	if label != "" {
		where.And("label = ?", label)
	}
	q, args, err := bqb.New("SELECT ts, series, label, value FROM ?", bqb.Embedded(table)).
		Space("?", where).
		Space("ORDER BY ts ASC").
		ToSql()
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.MetricPoint{}
	for rows.Next() {
		var p model.MetricPoint
		var ts int64
		if err := rows.Scan(&ts, &p.Series, &p.Label, &p.Value); err != nil {
			return nil, err
		}
		p.Timestamp = time.Unix(ts, 0).UTC()
		out = append(out, p)
	}
	return out, rows.Err()
}

// RollupMetrics aggregates srcRes into dstRes over buckets of bucketSec and prunes old rows.
func (s *TelemetryStore) RollupMetrics(ctx context.Context, srcRes, dstRes string, bucketSec int64, from, to time.Time) error {
	srcTable, err := metricsTable(srcRes)
	if err != nil {
		return err
	}
	dstTable, err := metricsTable(dstRes)
	if err != nil {
		return err
	}
	q := fmt.Sprintf(`
		INSERT INTO %s (ts, series, label, value)
		SELECT (ts / ?) * ? AS bucket, series, label, AVG(value)
		FROM %s
		WHERE ts >= ? AND ts <= ?
		GROUP BY series, label, bucket
		ON CONFLICT(series, label, ts) DO UPDATE SET value = excluded.value
	`, dstTable, srcTable)
	_, err = s.db.ExecContext(ctx, q, bucketSec, bucketSec, from.UTC().Unix(), to.UTC().Unix())
	return err
}

func (s *TelemetryStore) PruneMetrics(ctx context.Context, resolution string, olderThan time.Time) error {
	table, err := metricsTable(resolution)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, fmt.Sprintf(`DELETE FROM %s WHERE ts < ?`, table), olderThan.UTC().Unix())
	return err
}

// --- Alerts ---

func (s *TelemetryStore) InsertAlert(ctx context.Context, a model.AlertRecord) error {
	_, err := s.db.ExecContext(ctx, `
		INSERT INTO alerts (id, rule, severity, title, message, entity_key, device_id, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
	`, a.ID, a.Rule, a.Severity, a.Title, a.Message, a.EntityKey, a.DeviceID, a.CreatedAt.UTC().Format(time.RFC3339Nano))
	return err
}

func (s *TelemetryStore) ListAlerts(ctx context.Context, limit int, unackedOnly bool) ([]model.AlertRecord, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	where := bqb.Optional("WHERE")
	if unackedOnly {
		where.And("acknowledged_at IS NULL")
	}
	q, args, err := bqb.New(`SELECT id, rule, severity, title, message, entity_key, device_id, created_at, acknowledged_at, resolved_at FROM alerts`).
		Space("?", where).
		Space("ORDER BY created_at DESC LIMIT ?", limit).
		ToSql()
	if err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []model.AlertRecord{}
	for rows.Next() {
		var a model.AlertRecord
		var createdStr string
		var ackStr, resStr sql.NullString
		if err := rows.Scan(&a.ID, &a.Rule, &a.Severity, &a.Title, &a.Message, &a.EntityKey, &a.DeviceID, &createdStr, &ackStr, &resStr); err != nil {
			return nil, err
		}
		a.CreatedAt, _ = time.Parse(time.RFC3339Nano, createdStr)
		if ackStr.Valid {
			if t, e := time.Parse(time.RFC3339Nano, ackStr.String); e == nil {
				a.AcknowledgedAt = &t
			}
		}
		if resStr.Valid {
			if t, e := time.Parse(time.RFC3339Nano, resStr.String); e == nil {
				a.ResolvedAt = &t
			}
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (s *TelemetryStore) AcknowledgeAlert(ctx context.Context, id string) error {
	res, err := s.db.ExecContext(ctx, `UPDATE alerts SET acknowledged_at = ? WHERE id = ?`, time.Now().UTC().Format(time.RFC3339Nano), id)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *TelemetryStore) ResolveAlertByEntity(ctx context.Context, rule, entityKey string) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE alerts SET resolved_at = ?
		WHERE rule = ? AND entity_key = ? AND resolved_at IS NULL
	`, time.Now().UTC().Format(time.RFC3339Nano), rule, entityKey)
	return err
}
