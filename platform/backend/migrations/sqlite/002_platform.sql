-- SQLite version of 002_platform.sql

ALTER TABLE THREAT_FINDING ADD COLUMN title VARCHAR(255);
ALTER TABLE THREAT_FINDING ADD COLUMN description TEXT;
ALTER TABLE THREAT_FINDING ADD COLUMN resource_type VARCHAR(50);
ALTER TABLE THREAT_FINDING ADD COLUMN region VARCHAR(30);
ALTER TABLE THREAT_FINDING ADD COLUMN first_seen_at DATETIME;
ALTER TABLE THREAT_FINDING ADD COLUMN last_seen_at DATETIME;
ALTER TABLE THREAT_FINDING ADD COLUMN event_count INT NOT NULL DEFAULT 1;
ALTER TABLE THREAT_FINDING ADD COLUMN is_sample INTEGER NOT NULL DEFAULT 0;
ALTER TABLE THREAT_FINDING ADD COLUMN raw_json TEXT;
ALTER TABLE THREAT_FINDING ADD COLUMN synced_at DATETIME;
CREATE INDEX idx_finding_seen ON THREAT_FINDING (last_seen_at);
ALTER TABLE INCIDENT ADD COLUMN contained_at DATETIME;
ALTER TABLE INCIDENT ADD COLUMN resolution_note TEXT;
ALTER TABLE INCIDENT ADD COLUMN updated_at DATETIME;
CREATE TABLE PLATFORM_USER (
  user_id               VARCHAR(36)  PRIMARY KEY,
  email                 VARCHAR(254) NOT NULL,
  name                  VARCHAR(120) NOT NULL,
  role                  VARCHAR(20)  NOT NULL,
  status                VARCHAR(20)  NOT NULL,
  password_hash         VARCHAR(255) NOT NULL,
  must_change_password  INTEGER   NOT NULL DEFAULT 1,
  password_changed_at   DATETIME,
  mfa_secret            VARCHAR(64),
  mfa_enrolled          INTEGER   NOT NULL DEFAULT 0,
  last_totp_step        BIGINT       NOT NULL DEFAULT 0,
  failed_attempts       INT          NOT NULL DEFAULT 0,
  locked_until          DATETIME,
  last_login_at         DATETIME,
  created_at            DATETIME  NOT NULL,
  updated_at            DATETIME  NOT NULL,
  UNIQUE (email),
  CHECK (role IN ('admin', 'analyst', 'responder', 'network', 'auditor')),
  CHECK (status IN ('active', 'disabled'))
);
CREATE TABLE USER_SESSION (
  token_hash    CHAR(64)     PRIMARY KEY,
  user_id       VARCHAR(36)  NOT NULL,
  stage         VARCHAR(20)  NOT NULL,
  pending_secret VARCHAR(64),
  created_at    DATETIME  NOT NULL,
  last_seen_at  DATETIME  NOT NULL,
  expires_at    DATETIME  NOT NULL,
  ip            VARCHAR(45),
  user_agent    VARCHAR(255),
  FOREIGN KEY (user_id) REFERENCES PLATFORM_USER(user_id) ON DELETE CASCADE,
  CHECK (stage IN ('password', 'change_password', 'enrol', 'mfa', 'active'))
);
CREATE INDEX idx_session_user ON USER_SESSION (user_id);
CREATE TABLE AUDIT_LOG (
  audit_id  INTEGER PRIMARY KEY AUTOINCREMENT,
  at        DATETIME  NOT NULL,
  actor     VARCHAR(254) NOT NULL,
  action    VARCHAR(40)  NOT NULL,
  target    VARCHAR(255),
  outcome   VARCHAR(10)  NOT NULL,
  detail    TEXT,
  ip        VARCHAR(45),
  CHECK (outcome IN ('success', 'failed', 'denied'))
);
CREATE INDEX idx_audit_at ON AUDIT_LOG (at);
CREATE INDEX idx_audit_actor ON AUDIT_LOG (actor, at);
CREATE TABLE PLATFORM_SETTING (
  setting_key    VARCHAR(64)  PRIMARY KEY,
  setting_value  TEXT         NOT NULL,
  updated_at     DATETIME  NOT NULL,
  updated_by     VARCHAR(254)
);
CREATE TABLE INCIDENT_NOTE (
  note_id      INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id  VARCHAR(64)  NOT NULL,
  author       VARCHAR(254) NOT NULL,
  body         TEXT         NOT NULL,
  created_at   DATETIME  NOT NULL,
  FOREIGN KEY (incident_id) REFERENCES INCIDENT(incident_id)
);
CREATE INDEX idx_note_incident ON INCIDENT_NOTE (incident_id);
CREATE TABLE INCIDENT_RUNBOOK (
  incident_id  VARCHAR(64)  PRIMARY KEY,
  runbook      VARCHAR(40)  NOT NULL,
  steps_json   TEXT         NOT NULL,
  updated_at   DATETIME  NOT NULL,
  updated_by   VARCHAR(254),
  FOREIGN KEY (incident_id) REFERENCES INCIDENT(incident_id)
);
