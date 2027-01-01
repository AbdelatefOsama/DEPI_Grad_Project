-- Platform tables: users, sessions, audit log, settings, incident notes and runbooks.
-- Also adds the GuardDuty details the platform shows to THREAT_FINDING and INCIDENT.

ALTER TABLE THREAT_FINDING
  ADD COLUMN title          VARCHAR(255),
  ADD COLUMN description    TEXT,
  ADD COLUMN resource_type  VARCHAR(50),
  ADD COLUMN region         VARCHAR(30),
  ADD COLUMN first_seen_at  DATETIME(6),
  ADD COLUMN last_seen_at   DATETIME(6),
  ADD COLUMN event_count    INT NOT NULL DEFAULT 1,
  ADD COLUMN is_sample      TINYINT(1) NOT NULL DEFAULT 0,
  ADD COLUMN raw_json       MEDIUMTEXT,
  ADD COLUMN synced_at      DATETIME(6),
  ADD INDEX idx_finding_seen (last_seen_at);

ALTER TABLE INCIDENT
  ADD COLUMN contained_at     DATETIME(6),
  ADD COLUMN resolution_note  TEXT,
  ADD COLUMN updated_at       DATETIME(6);

CREATE TABLE PLATFORM_USER (
  user_id               VARCHAR(36)  PRIMARY KEY,
  email                 VARCHAR(254) NOT NULL,
  name                  VARCHAR(120) NOT NULL,
  role                  VARCHAR(20)  NOT NULL,
  status                VARCHAR(20)  NOT NULL,
  password_hash         VARCHAR(255) NOT NULL,
  must_change_password  TINYINT(1)   NOT NULL DEFAULT 1,
  password_changed_at   DATETIME(6),
  mfa_secret            VARCHAR(64),
  mfa_enrolled          TINYINT(1)   NOT NULL DEFAULT 0,
  last_totp_step        BIGINT       NOT NULL DEFAULT 0,
  failed_attempts       INT          NOT NULL DEFAULT 0,
  locked_until          DATETIME(6),
  last_login_at         DATETIME(6),
  created_at            DATETIME(6)  NOT NULL,
  updated_at            DATETIME(6)  NOT NULL,
  UNIQUE KEY uq_user_email (email),
  CHECK (role IN ('admin', 'analyst', 'responder', 'network', 'auditor')),
  CHECK (status IN ('active', 'disabled'))
) ENGINE=InnoDB;

CREATE TABLE USER_SESSION (
  token_hash    CHAR(64)     PRIMARY KEY,
  user_id       VARCHAR(36)  NOT NULL,
  stage         VARCHAR(20)  NOT NULL,
  pending_secret VARCHAR(64),
  created_at    DATETIME(6)  NOT NULL,
  last_seen_at  DATETIME(6)  NOT NULL,
  expires_at    DATETIME(6)  NOT NULL,
  ip            VARCHAR(45),
  user_agent    VARCHAR(255),
  FOREIGN KEY (user_id) REFERENCES PLATFORM_USER(user_id) ON DELETE CASCADE,
  INDEX idx_session_user (user_id),
  CHECK (stage IN ('password', 'change_password', 'enrol', 'mfa', 'active'))
) ENGINE=InnoDB;

CREATE TABLE AUDIT_LOG (
  audit_id  BIGINT       AUTO_INCREMENT PRIMARY KEY,
  at        DATETIME(6)  NOT NULL,
  actor     VARCHAR(254) NOT NULL,
  action    VARCHAR(40)  NOT NULL,
  target    VARCHAR(255),
  outcome   VARCHAR(10)  NOT NULL,
  detail    TEXT,
  ip        VARCHAR(45),
  INDEX idx_audit_at (at),
  INDEX idx_audit_actor (actor, at),
  CHECK (outcome IN ('success', 'failed', 'denied'))
) ENGINE=InnoDB;

CREATE TABLE PLATFORM_SETTING (
  setting_key    VARCHAR(64)  PRIMARY KEY,
  setting_value  TEXT         NOT NULL,
  updated_at     DATETIME(6)  NOT NULL,
  updated_by     VARCHAR(254)
) ENGINE=InnoDB;

CREATE TABLE INCIDENT_NOTE (
  note_id      BIGINT       AUTO_INCREMENT PRIMARY KEY,
  incident_id  VARCHAR(64)  NOT NULL,
  author       VARCHAR(254) NOT NULL,
  body         TEXT         NOT NULL,
  created_at   DATETIME(6)  NOT NULL,
  FOREIGN KEY (incident_id) REFERENCES INCIDENT(incident_id),
  INDEX idx_note_incident (incident_id)
) ENGINE=InnoDB;

CREATE TABLE INCIDENT_RUNBOOK (
  incident_id  VARCHAR(64)  PRIMARY KEY,
  runbook      VARCHAR(40)  NOT NULL,
  steps_json   TEXT         NOT NULL,
  updated_at   DATETIME(6)  NOT NULL,
  updated_by   VARCHAR(254),
  FOREIGN KEY (incident_id) REFERENCES INCIDENT(incident_id)
) ENGINE=InnoDB;
