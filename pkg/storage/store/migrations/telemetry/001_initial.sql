-- +goose Up
CREATE TABLE leases (
	id TEXT PRIMARY KEY,
	family INTEGER NOT NULL,
	network_id TEXT NOT NULL,
	ip TEXT NOT NULL UNIQUE,
	mac TEXT NOT NULL,
	duid TEXT NOT NULL DEFAULT '',
	hostname TEXT NOT NULL DEFAULT '',
	device_id TEXT NOT NULL DEFAULT '',
	pool_name TEXT NOT NULL DEFAULT '',
	is_static INTEGER NOT NULL DEFAULT 0,
	acquired_at TEXT NOT NULL,
	expires_at TEXT NOT NULL,
	state TEXT NOT NULL
);
CREATE INDEX idx_leases_mac ON leases(mac);
CREATE INDEX idx_leases_net_state ON leases(network_id, state);
CREATE INDEX idx_leases_expires ON leases(expires_at);

CREATE TABLE discovered_devices (
	mac TEXT PRIMARY KEY,
	vendor TEXT NOT NULL DEFAULT '',
	last_ipv4 TEXT NOT NULL DEFAULT '',
	last_ipv6 TEXT NOT NULL DEFAULT '',
	observed_hostname TEXT NOT NULL DEFAULT '',
	fingerprint TEXT NOT NULL DEFAULT '',
	network_id TEXT NOT NULL DEFAULT '',
	interface TEXT NOT NULL DEFAULT '',
	first_seen TEXT NOT NULL,
	last_seen TEXT NOT NULL,
	online INTEGER NOT NULL DEFAULT 0,
	device_id TEXT NOT NULL DEFAULT ''
);

CREATE TABLE dns_queries (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	ts INTEGER NOT NULL,
	client_ip TEXT NOT NULL,
	device_id TEXT NOT NULL DEFAULT '',
	device_name TEXT NOT NULL DEFAULT '',
	domain TEXT NOT NULL,
	qtype TEXT NOT NULL,
	protocol TEXT NOT NULL,
	action TEXT NOT NULL,
	rule TEXT NOT NULL DEFAULT '',
	upstream TEXT NOT NULL DEFAULT '',
	rcode TEXT NOT NULL,
	answer TEXT NOT NULL DEFAULT '',
	duration_ms REAL NOT NULL
);
CREATE INDEX idx_dns_queries_ts ON dns_queries(ts DESC);
CREATE INDEX idx_dns_queries_client ON dns_queries(client_ip, ts DESC);
CREATE INDEX idx_dns_queries_domain ON dns_queries(domain, ts DESC);
CREATE INDEX idx_dns_queries_action ON dns_queries(action, ts DESC);

CREATE TABLE metrics_10s (
	ts INTEGER NOT NULL,
	series TEXT NOT NULL,
	label TEXT NOT NULL,
	value REAL NOT NULL,
	PRIMARY KEY (series, label, ts)
);
CREATE INDEX idx_metrics_10s_ts ON metrics_10s(ts);

CREATE TABLE metrics_1m (
	ts INTEGER NOT NULL,
	series TEXT NOT NULL,
	label TEXT NOT NULL,
	value REAL NOT NULL,
	PRIMARY KEY (series, label, ts)
);
CREATE INDEX idx_metrics_1m_ts ON metrics_1m(ts);

CREATE TABLE metrics_1h (
	ts INTEGER NOT NULL,
	series TEXT NOT NULL,
	label TEXT NOT NULL,
	value REAL NOT NULL,
	PRIMARY KEY (series, label, ts)
);
CREATE INDEX idx_metrics_1h_ts ON metrics_1h(ts);

CREATE TABLE alerts (
	id TEXT PRIMARY KEY,
	rule TEXT NOT NULL,
	severity TEXT NOT NULL,
	title TEXT NOT NULL,
	message TEXT NOT NULL,
	entity_key TEXT NOT NULL DEFAULT '',
	device_id TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	acknowledged_at TEXT,
	resolved_at TEXT
);
CREATE INDEX idx_alerts_created ON alerts(created_at DESC);
CREATE INDEX idx_alerts_rule_entity ON alerts(rule, entity_key);

-- +goose Down
DROP TABLE IF EXISTS alerts;
DROP TABLE IF EXISTS metrics_1h;
DROP TABLE IF EXISTS metrics_1m;
DROP TABLE IF EXISTS metrics_10s;
DROP TABLE IF EXISTS dns_queries;
DROP TABLE IF EXISTS discovered_devices;
DROP TABLE IF EXISTS leases;
