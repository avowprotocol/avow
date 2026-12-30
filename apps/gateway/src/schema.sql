-- Avow Gateway (design §11). No call content and no full phone numbers: people are salted hashes.

CREATE TABLE IF NOT EXISTS gw_calls (
  id          text PRIMARY KEY,
  agent       text NOT NULL,
  call_ref    text NOT NULL,
  status      text NOT NULL,
  intent_hash text,
  code        text,
  person_hash text NOT NULL,
  answer      jsonb NOT NULL,
  created_at  bigint NOT NULL,
  ended_at    bigint,
  UNIQUE (agent, call_ref)
);
CREATE INDEX IF NOT EXISTS gw_calls_created ON gw_calls (created_at);

CREATE TABLE IF NOT EXISTS gw_actions (
  id         text PRIMARY KEY,
  call_id    text NOT NULL,
  agent      text NOT NULL,
  action     text NOT NULL,
  status     text NOT NULL,
  created_at bigint NOT NULL
);
CREATE INDEX IF NOT EXISTS gw_actions_call ON gw_actions (call_id);

-- Messages (docs/gateway/messaging-design.md): no text, no number, no address.
CREATE TABLE IF NOT EXISTS gw_messages (
  id          text PRIMARY KEY,
  agent       text NOT NULL,
  message_ref text NOT NULL,
  channel     text NOT NULL,
  status      text NOT NULL,
  intent_hash text,
  code        text,
  person_hash text NOT NULL,
  body_hash   text,
  answer      jsonb NOT NULL,
  sign        jsonb,
  created_at  bigint NOT NULL,
  closed_at   bigint,
  UNIQUE (agent, message_ref)
);
CREATE INDEX IF NOT EXISTS gw_messages_created ON gw_messages (created_at);
CREATE INDEX IF NOT EXISTS gw_messages_open ON gw_messages (status) WHERE status = 'allowed';

CREATE TABLE IF NOT EXISTS gw_contacts (
  agent       text NOT NULL,
  person_hash text NOT NULL,
  at          bigint NOT NULL
);
CREATE INDEX IF NOT EXISTS gw_contacts_agent ON gw_contacts (agent, at);
CREATE INDEX IF NOT EXISTS gw_contacts_person ON gw_contacts (agent, person_hash, at);

CREATE TABLE IF NOT EXISTS gw_optouts (
  person_hash text NOT NULL,
  scope       text NOT NULL,
  at          bigint NOT NULL,
  PRIMARY KEY (person_hash, scope)
);

CREATE TABLE IF NOT EXISTS gw_stopped (
  agent   text PRIMARY KEY,
  stopped boolean NOT NULL,
  at      bigint NOT NULL
);

CREATE TABLE IF NOT EXISTS gw_receipts (
  log  text NOT NULL,
  seq  integer NOT NULL,
  hash text NOT NULL,
  jws  text NOT NULL,
  at   bigint NOT NULL,
  PRIMARY KEY (log, seq)
);
