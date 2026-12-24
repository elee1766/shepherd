-- +goose Up
DROP TABLE IF EXISTS metrics_1h;
DROP TABLE IF EXISTS metrics_1m;
DROP TABLE IF EXISTS metrics_10s;

-- +goose Down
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
