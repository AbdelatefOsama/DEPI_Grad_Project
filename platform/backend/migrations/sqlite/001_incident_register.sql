-- SQLite version of 001_incident_register.sql (used until the RDS instance exists).

CREATE TABLE VPC (
  vpc_id       VARCHAR(64)  PRIMARY KEY,
  name         VARCHAR(100) NOT NULL,
  cidr_block   VARCHAR(18)  NOT NULL,
  environment  VARCHAR(50)
);

CREATE TABLE AVAILABILITY_ZONE (
  az_id   VARCHAR(64) PRIMARY KEY,
  region  VARCHAR(30) NOT NULL,
  name    VARCHAR(50) NOT NULL,
  UNIQUE (region, name)
);

CREATE TABLE ROUTE_TABLE (
  route_table_id  VARCHAR(64)  PRIMARY KEY,
  vpc_id          VARCHAR(64)  NOT NULL,
  name            VARCHAR(100),
  FOREIGN KEY (vpc_id) REFERENCES VPC(vpc_id)
);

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
);

CREATE TABLE AWS_RESOURCE (
  resource_id    VARCHAR(64)  PRIMARY KEY,
  subnet_id      VARCHAR(64),
  resource_type  VARCHAR(50)  NOT NULL,
  name           VARCHAR(150),
  status         VARCHAR(30)  NOT NULL,
  FOREIGN KEY (subnet_id) REFERENCES SUBNET(subnet_id),
  CHECK (status IN ('running', 'stopped', 'quarantined', 'terminated'))
);

CREATE TABLE SECURITY_GROUP (
  sg_id    VARCHAR(64)  PRIMARY KEY,
  vpc_id   VARCHAR(64)  NOT NULL,
  name     VARCHAR(100) NOT NULL,
  purpose  VARCHAR(255),
  FOREIGN KEY (vpc_id) REFERENCES VPC(vpc_id)
);

CREATE TABLE RESOURCE_SECURITY_GROUP (
  resource_id  VARCHAR(64) NOT NULL,
  sg_id        VARCHAR(64) NOT NULL,
  PRIMARY KEY (resource_id, sg_id),
  FOREIGN KEY (resource_id) REFERENCES AWS_RESOURCE(resource_id),
  FOREIGN KEY (sg_id)       REFERENCES SECURITY_GROUP(sg_id)
);

CREATE TABLE LOG_SOURCE (
  source_id    VARCHAR(64)  PRIMARY KEY,
  source_type  VARCHAR(50)  NOT NULL,
  destination  VARCHAR(255),
  CHECK (source_type IN ('cloudtrail', 'vpc_flow_logs', 'alb', 'waf', 'client_vpn'))
);

CREATE TABLE LOG_EVENT (
  event_id     VARCHAR(64)  PRIMARY KEY,
  source_id    VARCHAR(64)  NOT NULL,
  resource_id  VARCHAR(64),
  event_time   DATETIME  NOT NULL,
  event_type   VARCHAR(100) NOT NULL,
  details      TEXT,
  FOREIGN KEY (source_id)   REFERENCES LOG_SOURCE(source_id),
  FOREIGN KEY (resource_id) REFERENCES AWS_RESOURCE(resource_id)
);

CREATE TABLE THREAT_FINDING (
  finding_id    VARCHAR(64)   PRIMARY KEY,
  resource_id   VARCHAR(64)   NOT NULL,
  event_id      VARCHAR(64),
  finding_type  VARCHAR(150)  NOT NULL,
  severity      DECIMAL(3,1)  NOT NULL,
  status        VARCHAR(30)   NOT NULL,
  FOREIGN KEY (resource_id) REFERENCES AWS_RESOURCE(resource_id),
  FOREIGN KEY (event_id)    REFERENCES LOG_EVENT(event_id),
  CHECK (severity BETWEEN 1.0 AND 10.0),
  CHECK (status IN ('active', 'archived'))
);

CREATE TABLE INCIDENT (
  incident_id  VARCHAR(64)  PRIMARY KEY,
  finding_id   VARCHAR(64)  NOT NULL,
  detected_at  DATETIME  NOT NULL,
  status       VARCHAR(30)  NOT NULL,
  resolved_at  DATETIME,
  UNIQUE (finding_id),
  FOREIGN KEY (finding_id) REFERENCES THREAT_FINDING(finding_id),
  CHECK (status IN ('open', 'contained', 'investigating',
                    'resolved', 'false_positive')),
  CHECK (resolved_at IS NULL OR resolved_at >= detected_at)
);

CREATE TABLE RESPONSE_ACTION (
  action_id        VARCHAR(64)  PRIMARY KEY,
  incident_id      VARCHAR(64)  NOT NULL,
  action_type      VARCHAR(100) NOT NULL,
  executed_by      VARCHAR(150) NOT NULL,   -- 'lambda:isolate-instance' or IAM user ARN
  executed_at      DATETIME,
  result           TEXT,
  previous_state   TEXT,                     -- e.g. original security group IDs
  rollback_status  VARCHAR(50),
  FOREIGN KEY (incident_id) REFERENCES INCIDENT(incident_id),
  CHECK (action_type IN ('quarantine_sg', 'deregister_target', 'snapshot_ebs',
                         'tag_instance', 'notify', 'rollback', 'manual'))
);

CREATE TABLE EBS_SNAPSHOT (
  snapshot_id  VARCHAR(64) PRIMARY KEY,
  action_id    VARCHAR(64) NOT NULL,
  resource_id  VARCHAR(64) NOT NULL,
  created_at   DATETIME NOT NULL,
  status       VARCHAR(30) NOT NULL,
  FOREIGN KEY (action_id)   REFERENCES RESPONSE_ACTION(action_id),
  FOREIGN KEY (resource_id) REFERENCES AWS_RESOURCE(resource_id),
  CHECK (status IN ('pending', 'completed', 'error'))
);

CREATE TABLE CLOUDWATCH_ALARM (
  alarm_id          VARCHAR(64)  PRIMARY KEY,
  alarm_name        VARCHAR(150) NOT NULL,
  metric_or_filter  VARCHAR(255),
  state             VARCHAR(30)  NOT NULL,
  CHECK (state IN ('OK', 'ALARM', 'INSUFFICIENT_DATA'))
);

CREATE TABLE SNS_TOPIC (
  topic_id    VARCHAR(64)  PRIMARY KEY,
  topic_name  VARCHAR(150) NOT NULL,
  purpose     VARCHAR(255)
);

CREATE TABLE NOTIFICATION (
  notification_id  VARCHAR(64) PRIMARY KEY,
  incident_id      VARCHAR(64),
  alarm_id         VARCHAR(64),
  topic_id         VARCHAR(64) NOT NULL,
  message          TEXT        NOT NULL,
  sent_at          DATETIME,
  delivery_status  VARCHAR(30) NOT NULL,
  FOREIGN KEY (incident_id) REFERENCES INCIDENT(incident_id),
  FOREIGN KEY (alarm_id)    REFERENCES CLOUDWATCH_ALARM(alarm_id),
  FOREIGN KEY (topic_id)    REFERENCES SNS_TOPIC(topic_id),
  CHECK (incident_id IS NOT NULL OR alarm_id IS NOT NULL),
  CHECK (delivery_status IN ('pending', 'sent', 'failed'))
);

CREATE INDEX idx_resource_type ON AWS_RESOURCE (resource_type);
CREATE INDEX idx_resource_status ON AWS_RESOURCE (status);
CREATE INDEX idx_event_time ON LOG_EVENT (event_time);
CREATE INDEX idx_event_type ON LOG_EVENT (event_type);
CREATE INDEX idx_event_resource ON LOG_EVENT (resource_id, event_time);
CREATE INDEX idx_finding_status ON THREAT_FINDING (status, severity);
CREATE INDEX idx_incident_status ON INCIDENT (status, detected_at);
CREATE INDEX idx_action_incident ON RESPONSE_ACTION (incident_id);
CREATE INDEX idx_snapshot_resource ON EBS_SNAPSHOT (resource_id, created_at);
CREATE INDEX idx_notification_status ON NOTIFICATION (delivery_status);
