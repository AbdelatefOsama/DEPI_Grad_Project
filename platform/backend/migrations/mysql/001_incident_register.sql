-- Incident register from the project ERD (System Design Part 2). Tables use InnoDB, utf8mb4.


-- ===== Network infrastructure =====
CREATE TABLE VPC (
  vpc_id       VARCHAR(64)  PRIMARY KEY,
  name         VARCHAR(100) NOT NULL,
  cidr_block   VARCHAR(18)  NOT NULL,
  environment  VARCHAR(50)
) ENGINE=InnoDB;

CREATE TABLE AVAILABILITY_ZONE (
  az_id   VARCHAR(64) PRIMARY KEY,
  region  VARCHAR(30) NOT NULL,
  name    VARCHAR(50) NOT NULL,
  UNIQUE KEY uq_az (region, name)
) ENGINE=InnoDB;

CREATE TABLE ROUTE_TABLE (
  route_table_id  VARCHAR(64)  PRIMARY KEY,
  vpc_id          VARCHAR(64)  NOT NULL,
  name            VARCHAR(100),
  FOREIGN KEY (vpc_id) REFERENCES VPC(vpc_id)
) ENGINE=InnoDB;

CREATE TABLE SUBNET (
  subnet_id       VARCHAR(64) PRIMARY KEY,
  vpc_id          VARCHAR(64) NOT NULL,
  az_id           VARCHAR(64) NOT NULL,
  route_table_id  VARCHAR(64),
  cidr_block      VARCHAR(18) NOT NULL,
  tier            VARCHAR(30),
  FOREIGN KEY (vpc_id)         REFERENCES VPC(vpc_id),
  FOREIGN KEY (az_id)          REFERENCES AVAILABILITY_ZONE(az_id),
  FOREIGN KEY (route_table_id) REFERENCES ROUTE_TABLE(route_table_id),
  CHECK (tier IN ('public', 'app', 'data', 'vpn'))
) ENGINE=InnoDB;

-- ===== Resources & security groups =====
CREATE TABLE AWS_RESOURCE (
  resource_id    VARCHAR(64)  PRIMARY KEY,
  subnet_id      VARCHAR(64),
  resource_type  VARCHAR(50)  NOT NULL,
  name           VARCHAR(150),
  status         VARCHAR(30)  NOT NULL,
  FOREIGN KEY (subnet_id) REFERENCES SUBNET(subnet_id),
  INDEX idx_resource_type (resource_type),
  INDEX idx_resource_status (status),
  CHECK (status IN ('running', 'stopped', 'quarantined', 'terminated'))
) ENGINE=InnoDB;

CREATE TABLE SECURITY_GROUP (
  sg_id    VARCHAR(64)  PRIMARY KEY,
  vpc_id   VARCHAR(64)  NOT NULL,
  name     VARCHAR(100) NOT NULL,
  purpose  VARCHAR(255),
  FOREIGN KEY (vpc_id) REFERENCES VPC(vpc_id)
) ENGINE=InnoDB;

CREATE TABLE RESOURCE_SECURITY_GROUP (
  resource_id  VARCHAR(64) NOT NULL,
  sg_id        VARCHAR(64) NOT NULL,
  PRIMARY KEY (resource_id, sg_id),
  FOREIGN KEY (resource_id) REFERENCES AWS_RESOURCE(resource_id),
  FOREIGN KEY (sg_id)       REFERENCES SECURITY_GROUP(sg_id)
) ENGINE=InnoDB;

-- ===== Logging & threat detection =====
CREATE TABLE LOG_SOURCE (
  source_id    VARCHAR(64)  PRIMARY KEY,
  source_type  VARCHAR(50)  NOT NULL,
  destination  VARCHAR(255),
  CHECK (source_type IN ('cloudtrail', 'vpc_flow_logs', 'alb', 'waf', 'client_vpn'))
) ENGINE=InnoDB;

CREATE TABLE LOG_EVENT (
  event_id     VARCHAR(64)  PRIMARY KEY,
  source_id    VARCHAR(64)  NOT NULL,
  resource_id  VARCHAR(64),
  event_time   DATETIME(6)  NOT NULL,
  event_type   VARCHAR(100) NOT NULL,
  details      JSON,
  FOREIGN KEY (source_id)   REFERENCES LOG_SOURCE(source_id),
  FOREIGN KEY (resource_id) REFERENCES AWS_RESOURCE(resource_id),
  INDEX idx_event_time (event_time),
  INDEX idx_event_type (event_type),
  INDEX idx_event_resource (resource_id, event_time)
) ENGINE=InnoDB;

CREATE TABLE THREAT_FINDING (
  finding_id    VARCHAR(64)   PRIMARY KEY,
  resource_id   VARCHAR(64)   NOT NULL,
  event_id      VARCHAR(64),
  finding_type  VARCHAR(150)  NOT NULL,
  severity      DECIMAL(3,1)  NOT NULL,
  status        VARCHAR(30)   NOT NULL,
  FOREIGN KEY (resource_id) REFERENCES AWS_RESOURCE(resource_id),
  FOREIGN KEY (event_id)    REFERENCES LOG_EVENT(event_id),
  INDEX idx_finding_status (status, severity),
  CHECK (severity BETWEEN 1.0 AND 10.0),
  CHECK (status IN ('active', 'archived'))
) ENGINE=InnoDB;

-- ===== Incident response & notification =====
CREATE TABLE INCIDENT (
  incident_id  VARCHAR(64)  PRIMARY KEY,
  finding_id   VARCHAR(64)  NOT NULL,
  detected_at  DATETIME(6)  NOT NULL,
  status       VARCHAR(30)  NOT NULL,
  resolved_at  DATETIME(6),
  UNIQUE KEY uq_incident_finding (finding_id),
  FOREIGN KEY (finding_id) REFERENCES THREAT_FINDING(finding_id),
  INDEX idx_incident_status (status, detected_at),
  CHECK (status IN ('open', 'contained', 'investigating',
                    'resolved', 'false_positive')),
  CHECK (resolved_at IS NULL OR resolved_at >= detected_at)
) ENGINE=InnoDB;

CREATE TABLE RESPONSE_ACTION (
  action_id        VARCHAR(64)  PRIMARY KEY,
  incident_id      VARCHAR(64)  NOT NULL,
  action_type      VARCHAR(100) NOT NULL,
  executed_by      VARCHAR(150) NOT NULL,   -- 'lambda:isolate-instance' or IAM user ARN
  executed_at      DATETIME(6),
  result           TEXT,
  previous_state   JSON,                     -- e.g. original security group IDs
  rollback_status  VARCHAR(50),
  FOREIGN KEY (incident_id) REFERENCES INCIDENT(incident_id),
  INDEX idx_action_incident (incident_id),
  CHECK (action_type IN ('quarantine_sg', 'deregister_target', 'snapshot_ebs',
                         'tag_instance', 'notify', 'rollback', 'manual'))
) ENGINE=InnoDB;

CREATE TABLE EBS_SNAPSHOT (
  snapshot_id  VARCHAR(64) PRIMARY KEY,
  action_id    VARCHAR(64) NOT NULL,
  resource_id  VARCHAR(64) NOT NULL,
  created_at   DATETIME(6) NOT NULL,
  status       VARCHAR(30) NOT NULL,
  FOREIGN KEY (action_id)   REFERENCES RESPONSE_ACTION(action_id),
  FOREIGN KEY (resource_id) REFERENCES AWS_RESOURCE(resource_id),
  INDEX idx_snapshot_resource (resource_id, created_at),
  CHECK (status IN ('pending', 'completed', 'error'))
) ENGINE=InnoDB;

CREATE TABLE CLOUDWATCH_ALARM (
  alarm_id          VARCHAR(64)  PRIMARY KEY,
  alarm_name        VARCHAR(150) NOT NULL,
  metric_or_filter  VARCHAR(255),
  state             VARCHAR(30)  NOT NULL,
  CHECK (state IN ('OK', 'ALARM', 'INSUFFICIENT_DATA'))
) ENGINE=InnoDB;

CREATE TABLE SNS_TOPIC (
  topic_id    VARCHAR(64)  PRIMARY KEY,
  topic_name  VARCHAR(150) NOT NULL,
  purpose     VARCHAR(255)
) ENGINE=InnoDB;

CREATE TABLE NOTIFICATION (
  notification_id  VARCHAR(64) PRIMARY KEY,
  incident_id      VARCHAR(64),
  alarm_id         VARCHAR(64),
  topic_id         VARCHAR(64) NOT NULL,
  message          TEXT        NOT NULL,
  sent_at          DATETIME(6),
  delivery_status  VARCHAR(30) NOT NULL,
  FOREIGN KEY (incident_id) REFERENCES INCIDENT(incident_id),
  FOREIGN KEY (alarm_id)    REFERENCES CLOUDWATCH_ALARM(alarm_id),
  FOREIGN KEY (topic_id)    REFERENCES SNS_TOPIC(topic_id),
  INDEX idx_notification_status (delivery_status),
  CHECK (incident_id IS NOT NULL OR alarm_id IS NOT NULL),
  CHECK (delivery_status IN ('pending', 'sent', 'failed'))
) ENGINE=InnoDB;
