-- Aircraft Finder - MySQL Schema
-- Run this to set up the database

CREATE DATABASE IF NOT EXISTS airplane_museum_tracker
  CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

USE airplane_museum_tracker;

-- ─────────────────────────────────────────────
-- Users (admin login for web UI)
-- ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS users (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    username        VARCHAR(80)  NOT NULL UNIQUE,
    email           VARCHAR(200) DEFAULT NULL,
    -- Sign-up verification; see migrate_transactional_email.sql.
    email_verified_at TIMESTAMP  NULL DEFAULT NULL,
    email_verification_required BOOLEAN NOT NULL DEFAULT FALSE,
    password_hash   VARCHAR(256) NOT NULL,
    role            ENUM('admin','aircraft_admin','manager','viewer') NOT NULL DEFAULT 'viewer',
    is_active       BOOLEAN      DEFAULT TRUE,
    last_login      TIMESTAMP    NULL DEFAULT NULL,
    last_login_ip   VARCHAR(45)  DEFAULT NULL,
    last_logout     TIMESTAMP    NULL DEFAULT NULL,
    contribution_count INT       DEFAULT 0 NOT NULL,
    failed_login_count INT       NOT NULL DEFAULT 0,
    locked_until    TIMESTAMP    NULL DEFAULT NULL,
    -- Part of the login identity; rotating it revokes the user's sessions.
    -- See migrate_login_security.sql.
    session_token   VARCHAR(64)  NULL DEFAULT NULL,
    created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_users_email (email)
) ENGINE=InnoDB;

-- ─────────────────────────────────────────────
-- Failed-login counter per (username, client address)
-- ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS login_throttle (
    id            INT AUTO_INCREMENT PRIMARY KEY,
    username      VARCHAR(80) NOT NULL,
    ip            VARCHAR(45) NOT NULL,
    failed_count  INT         NOT NULL DEFAULT 0,
    locked_until  DATETIME    NULL DEFAULT NULL,
    updated_at    DATETIME    NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_login_throttle (username, ip),
    INDEX idx_login_throttle_updated (updated_at)
) ENGINE=InnoDB;

-- ─────────────────────────────────────────────
-- API Keys (token auth for programmatic access)
-- ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS api_keys (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    user_id     INT          NOT NULL,
    key_hash    VARCHAR(256) NOT NULL,
    key_prefix  VARCHAR(16)  DEFAULT NULL,
    label       VARCHAR(100) NOT NULL DEFAULT 'default',
    is_active   BOOLEAN      DEFAULT TRUE,
    permissions VARCHAR(50)  DEFAULT 'read',       -- 'read', 'readwrite', 'admin'
    created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    expires_at  TIMESTAMP    NULL DEFAULT NULL,    -- NULL = never expires
    last_used   TIMESTAMP    NULL DEFAULT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_key_hash (key_hash)
) ENGINE=InnoDB;

-- ─────────────────────────────────────────────
-- User ↔ Country assignments (scoped access)
-- ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS user_country_assignments (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    user_id     INT NOT NULL,
    country     VARCHAR(100) NOT NULL,
    created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    UNIQUE KEY uq_user_country (user_id, country)
) ENGINE=InnoDB;

-- ─────────────────────────────────────────────
-- Museums (international support)
-- ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS museums (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    name            VARCHAR(200)  NOT NULL,
    city            VARCHAR(100)  NOT NULL,
    state_province  VARCHAR(100)  DEFAULT NULL,      -- state, province, county, etc.
    country         VARCHAR(100)  NOT NULL DEFAULT 'United States',
    postal_code     VARCHAR(20)   DEFAULT NULL,       -- optional; format varies by country
    region          VARCHAR(50)   NOT NULL,            -- North America, Europe, Asia-Pacific, etc.
    address         VARCHAR(300)  DEFAULT NULL,
    website         VARCHAR(300)  DEFAULT NULL,
    -- Can an ordinary visitor walk in? 'public' = just turn up.
    -- 'appointment' = call ahead, by arrangement, or open-house only.
    -- 'restricted' = military base, escort or DoD ID required.
    -- Visitor-facing proximity search hides 'restricted' by default, the
    -- same way display_status hides aircraft that aren't on display.
    -- See migrate_museum_access.sql.
    access_type     ENUM('public','appointment','restricted')
                     NOT NULL DEFAULT 'public',
    latitude        DECIMAL(10,7) DEFAULT NULL,        -- nullable: not all museums have geocoords
    longitude       DECIMAL(10,7) DEFAULT NULL,
    created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_region  (region),
    INDEX idx_country (country),
    INDEX idx_state   (state_province),
    INDEX idx_postal  (postal_code),
    INDEX idx_access  (access_type)
) ENGINE=InnoDB;

-- ─────────────────────────────────────────────
-- User ↔ Museum assignments (scoped access)
-- ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS user_museum_assignments (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    user_id     INT NOT NULL,
    museum_id   INT NOT NULL,
    created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id)  REFERENCES users(id)   ON DELETE CASCADE,
    FOREIGN KEY (museum_id) REFERENCES museums(id) ON DELETE CASCADE,
    UNIQUE KEY uq_user_museum (user_id, museum_id)
) ENGINE=InnoDB;

-- ─────────────────────────────────────────────
-- Aircraft
-- ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS aircraft (
    id              INT AUTO_INCREMENT PRIMARY KEY,
    tail_number     VARCHAR(20)  DEFAULT NULL,
    model_name      VARCHAR(200) DEFAULT NULL,     -- type/model common name, e.g. "Cobra", "Hercules"
    aircraft_name   VARCHAR(200) DEFAULT NULL,     -- individual aircraft name, e.g. "Daisy Duke", "Bockscar"
    manufacturer    VARCHAR(100) NOT NULL,
    model           VARCHAR(50)  NOT NULL,         -- base designation, e.g. "AH-1", "C-130"
    variant         VARCHAR(50)  DEFAULT NULL,     -- e.g. "D", "J", "H"
    -- Manufacturer's construction number / msn. The only genuinely unique
    -- airframe identifier there is, but inconsistently transcribed between
    -- sources, so it informs duplicate detection rather than constraining it.
    construction_number VARCHAR(50) DEFAULT NULL,
    -- ISO 3166-1 alpha-2 of the operator whose marks the airframe wears --
    -- SAAF is ZA regardless of where it is displayed today. Two letters and
    -- not a country name because this one is part of a key: "USA"/"United
    -- States"/"US" as three spellings would defeat it. NULL = unknown.
    operator_country CHAR(2)     DEFAULT NULL,
    -- Joins model + variant the way aviation writes it: "SR-71A" not
    -- "SR-71-A". Three cases -- see join_designation() in models.py, which
    -- is the readable statement of this rule and must stay in agreement.
    full_designation VARCHAR(100) GENERATED ALWAYS
                     AS (CONCAT(model, CASE
                           WHEN variant IS NULL OR variant = '' THEN ''
                           WHEN LOCATE(LEFT(variant, 1), '0123456789') > 0 THEN CONCAT('-', variant)
                           WHEN LOCATE(RIGHT(model, 1), '0123456789') > 0 THEN variant
                           ELSE CONCAT(' ', variant)
                         END)) STORED,
    aircraft_type   ENUM('fixed_wing','rotary_wing','lighter_than_air','spacecraft','missile_rocket')
                     NOT NULL DEFAULT 'fixed_wing',
    wing_type       ENUM('monoplane','biplane','triplane') DEFAULT NULL,
    military_civilian ENUM('military','civilian') NOT NULL DEFAULT 'military',
    role_type       VARCHAR(30)  DEFAULT NULL,        -- depends on military_civilian
                    -- Military: bomber, transport, recon, electronic_warfare, fighter,
                    --           tanker, search_rescue, ground_attack, utility, test, drone
                    -- Civilian: commercial_transport, freighter, private, experimental,
                    --           utility, space, other
    year_built      INT          DEFAULT NULL,
    description     TEXT         DEFAULT NULL,
    created_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at      TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_tail       (tail_number),
    INDEX idx_model      (model),
    INDEX idx_variant    (variant),
    INDEX idx_full_desig (full_designation),
    INDEX idx_mfr_cn     (manufacturer, construction_number),
    -- Prevent duplicate airframes. Serial numbers are NATIONAL, so the key
    -- needs the full designation (F1CZ is not F1C-200; MiG-15UTI is not
    -- MiG-15) and the operator's country (Saudi F-86F 709 is not some other
    -- air force's F-86F 709). (model, tail_number) alone was false, and the
    -- only escape it left the importer was to blank the tail -- which cost 99
    -- of 1,072 Russian bort numbers. See migrate_airframe_identity.sql.
    --
    -- MySQL allows multiple NULLs through UNIQUE, so aircraft with an unknown
    -- tail number or unknown operator don't collide with each other (the API
    -- normalizes "" to NULL before insert). construction_number is
    -- deliberately NOT here: a fourth mostly-NULL column would gut the
    -- constraint. The application's duplicate finder uses it instead.
    UNIQUE KEY uq_airframe (full_designation, tail_number, operator_country),
    FULLTEXT idx_ft_search (model_name, aircraft_name, model, variant, tail_number, manufacturer)
) ENGINE=InnoDB;

-- ─────────────────────────────────────────────
-- Aircraft aliases (alternate names / search terms)
-- e.g. B-29 → "B29", "Superfortress"
-- ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS aircraft_aliases (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    aircraft_id INT NOT NULL,
    alias       VARCHAR(200) NOT NULL,
    FOREIGN KEY (aircraft_id) REFERENCES aircraft(id) ON DELETE CASCADE,
    INDEX idx_alias (alias)
) ENGINE=InnoDB;

-- ─────────────────────────────────────────────
-- Junction: which aircraft are at which museums
-- ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS aircraft_museum (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    aircraft_id INT NOT NULL,
    museum_id   INT NOT NULL,
    -- display_status is the visitor's answer to "can I see this aircraft
    -- here right now?" `on_loan` used to be a value but was ambiguous
    -- (whose perspective?) — dropped in migrate_display_status_drop_on_loan.sql.
    display_status ENUM('on_display','in_storage','under_restoration') DEFAULT 'on_display',
    notes       TEXT DEFAULT NULL,
    created_at  TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (aircraft_id) REFERENCES aircraft(id) ON DELETE CASCADE,
    FOREIGN KEY (museum_id)   REFERENCES museums(id)  ON DELETE CASCADE,
    UNIQUE KEY uq_aircraft_museum (aircraft_id, museum_id)
) ENGINE=InnoDB;

-- ─────────────────────────────────────────────
-- Museum objects and their exhibit links (see migrate_generalized_catalog.sql)
-- ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS catalog_items (
    id           INT AUTO_INCREMENT PRIMARY KEY,
    category     VARCHAR(50) NOT NULL,
    name         VARCHAR(200) NOT NULL,
    creator      VARCHAR(200) DEFAULT NULL,
    identifier   VARCHAR(100) DEFAULT NULL,
    date_label   VARCHAR(100) DEFAULT NULL,
    description  TEXT DEFAULT NULL,
    CONSTRAINT ck_catalog_items_category CHECK (category <> 'aircraft'),
    INDEX ix_catalog_items_category (category)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS catalog_exhibits (
    id             INT AUTO_INCREMENT PRIMARY KEY,
    item_id        INT NOT NULL,
    museum_id      INT NOT NULL,
    display_status ENUM('on_display','in_storage','under_restoration') NOT NULL DEFAULT 'on_display',
    notes          TEXT DEFAULT NULL,
    FOREIGN KEY (item_id) REFERENCES catalog_items(id) ON DELETE CASCADE,
    FOREIGN KEY (museum_id) REFERENCES museums(id) ON DELETE CASCADE,
    UNIQUE KEY uq_catalog_exhibits_item_museum (item_id, museum_id),
    INDEX ix_catalog_exhibits_museum_id (museum_id)
) ENGINE=InnoDB;

-- ─────────────────────────────────────────────
-- Aircraft templates
-- Reusable "type info" — admins pick one when creating a new aircraft to
-- pre-fill manufacturer / model / variant / etc. Per-airframe fields
-- (tail_number, aircraft_name, year_built) stay on Aircraft.
-- ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS aircraft_templates (
    id                 INT AUTO_INCREMENT PRIMARY KEY,
    name               VARCHAR(200) NOT NULL UNIQUE,
    manufacturer       VARCHAR(100) NOT NULL,
    model              VARCHAR(50)  NOT NULL,
    variant            VARCHAR(50)  DEFAULT NULL,
    model_name         VARCHAR(200) DEFAULT NULL,
    aircraft_type      ENUM('fixed_wing','rotary_wing','lighter_than_air','spacecraft')
                        NOT NULL DEFAULT 'fixed_wing',
    wing_type          ENUM('monoplane','biplane','triplane') DEFAULT NULL,
    military_civilian  ENUM('military','civilian') NOT NULL DEFAULT 'military',
    role_type          VARCHAR(30)  DEFAULT NULL,
    description        TEXT         DEFAULT NULL,
    created_at         TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at         TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_manufacturer (manufacturer),
    INDEX idx_model        (model)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS aircraft_template_aliases (
    id           INT AUTO_INCREMENT PRIMARY KEY,
    template_id  INT NOT NULL,
    alias        VARCHAR(200) NOT NULL,
    FOREIGN KEY (template_id) REFERENCES aircraft_templates(id) ON DELETE CASCADE,
    INDEX idx_alias (alias)
) ENGINE=InnoDB;

-- ─────────────────────────────────────────────
-- Aircraft types — shared, inherited type information
-- One write-up per designation, inherited by every airframe whose
-- normalized model+variant matches. Deliberately not manufacturer-scoped:
-- a Fuji-built UH-1H is still a UH-1H. Resolution is two-tier at render
-- time (exact variant, then base model) rather than an FK on aircraft, so
-- there is nothing to backfill and newly imported airframes inherit
-- immediately. See migrate_aircraft_types.sql and models.py.
-- ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS aircraft_types (
    id                INT AUTO_INCREMENT PRIMARY KEY,

    -- Designation this type describes. variant NULL = the base type, the
    -- fallback for every variant without a record of its own.
    model             VARCHAR(50)  NOT NULL,
    variant           VARCHAR(50)  DEFAULT NULL,
    -- Normalized model+variant, maintained by the application rather than
    -- generated: the test suite runs on SQLite, which cannot compile the
    -- MySQL string functions this would need, and the rule is clearer read
    -- as Python (type_match_key() in models.py, which is authoritative).
    match_key         VARCHAR(120) NOT NULL,
    slug              VARCHAR(120) NOT NULL,
    -- Normally NULL. Set only where a designation STRING is reused by
    -- unrelated aircraft (S-2 is Grumman Trackers AND Pitts biplanes; 47 and
    -- 737 are bare numbers), which restricts the type to matching builders.
    -- A scoped type never applies to an airframe it does not match. See
    -- migrate_aircraft_types_scope.sql and manufacturer_matches() in models.py.
    manufacturer_scope VARCHAR(100) NOT NULL DEFAULT '',

    -- manufacturer here is the ORIGINAL designer, shown as provenance.
    -- The airframe keeps its own builder, so a Fuji-built UH-1H still
    -- reads "Fuji" in its own spec table while inheriting Bell's write-up.
    display_name      VARCHAR(200) NOT NULL,
    manufacturer      VARCHAR(100) DEFAULT NULL,
    model_name        VARCHAR(200) DEFAULT NULL,
    also_built_by     VARCHAR(300) DEFAULT NULL,
    origin_country    CHAR(2)      DEFAULT NULL,

    description       TEXT         NOT NULL,

    aircraft_type     ENUM('fixed_wing','rotary_wing','lighter_than_air','spacecraft','missile_rocket')
                       NOT NULL DEFAULT 'fixed_wing',
    role_type         VARCHAR(30)  DEFAULT NULL,
    wing_type         ENUM('monoplane','biplane','triplane') DEFAULT NULL,
    military_civilian ENUM('military','civilian') NOT NULL DEFAULT 'military',

    first_flight_year INT          DEFAULT NULL,
    introduced_year   INT          DEFAULT NULL,
    retired_year      INT          DEFAULT NULL,
    number_built      INT          DEFAULT NULL,
    -- Which variant the figures below describe. A base type covers every
    -- variant but its numbers cannot, so the spec block says whose they are.
    spec_basis        VARCHAR(100) DEFAULT NULL,
    crew              VARCHAR(60)  DEFAULT NULL,
    engines           VARCHAR(200) DEFAULT NULL,
    length_m          DECIMAL(6,2) DEFAULT NULL,
    wingspan_m        DECIMAL(6,2) DEFAULT NULL,
    height_m          DECIMAL(6,2) DEFAULT NULL,
    max_speed_kmh     INT          DEFAULT NULL,
    range_km          INT          DEFAULT NULL,
    ceiling_m         INT          DEFAULT NULL,

    source_name       VARCHAR(300)  DEFAULT NULL,
    source_url        VARCHAR(1000) DEFAULT NULL,
    wikipedia_url     VARCHAR(1000) DEFAULT NULL,

    -- Unpublished types stay editable in admin and never reach a public page.
    is_published      BOOLEAN   NOT NULL DEFAULT TRUE,
    created_by        INT       DEFAULT NULL,
    created_at        TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at        TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,

    FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL,
    -- One write-up per designation PER SCOPE. This is the constraint that
    -- makes the whole feature work: it stops two half-finished F-104
    -- descriptions from both existing and the page picking arbitrarily,
    -- while still allowing a Grumman S-2 and a Pitts S-2 to coexist.
    -- manufacturer_scope is NOT NULL because MySQL counts NULLs as distinct
    -- in a UNIQUE index, which would defeat exactly that.
    UNIQUE KEY uq_type_match (match_key, manufacturer_scope),
    UNIQUE KEY uq_type_slug  (slug),
    INDEX idx_type_model     (model),
    INDEX idx_type_published (is_published)
) ENGINE=InnoDB;

-- ─────────────────────────────────────────────
-- Aircraft type aliases — alternate designations for one write-up
-- Aviation gives one aeroplane several names: a T-6 is also an AT-6 and an
-- SNJ, an F-104 built by Canadair is a CF-104, a Polish MiG-15 is a Lim-2.
-- They are catalogued under whatever is painted on them, so match_key alone
-- misses them. An alias is a second match_key pointing at an existing type:
-- no aircraft row changes, no text is duplicated, and a real type written
-- later for that designation automatically supersedes the alias.
-- See migrate_aircraft_type_aliases.sql and resolve_for() in models.py.
-- ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS aircraft_type_aliases (
    id                 INT AUTO_INCREMENT PRIMARY KEY,
    type_id            INT          NOT NULL,
    -- Stored whole rather than split into model/variant: an alias only ever
    -- needs to produce a match_key, and a split would be a second place for
    -- the join rule to drift from the one aircraft rows use.
    designation        VARCHAR(100) NOT NULL,
    match_key          VARCHAR(120) NOT NULL,
    -- As on aircraft_types, and it matters more here: several aliases are
    -- bare numbers ("204" is Bell's name for the UH-1), which would otherwise
    -- land on anything spelled the same. An alias must also satisfy the scope
    -- of the type it points at.
    manufacturer_scope VARCHAR(100) NOT NULL DEFAULT '',

    FOREIGN KEY (type_id) REFERENCES aircraft_types(id) ON DELETE CASCADE,
    UNIQUE KEY uq_type_alias_match (match_key, manufacturer_scope),
    INDEX idx_type_alias_type (type_id)
) ENGINE=InnoDB;

-- ─────────────────────────────────────────────
-- Aviation facts / trivia
-- aircraft_id is nullable: most facts are general, but one tied to an
-- airframe can also surface on that aircraft's detail page. SET NULL
-- rather than CASCADE so deleting an aircraft doesn't destroy the writing.
-- ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS aircraft_facts (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    fact        TEXT         NOT NULL,
    source_url  VARCHAR(500) DEFAULT NULL,
    aircraft_id INT          DEFAULT NULL,
    designations VARCHAR(255) DEFAULT NULL,
    is_active   BOOLEAN      NOT NULL DEFAULT TRUE,
    created_by  INT          DEFAULT NULL,
    created_at  TIMESTAMP    DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (aircraft_id) REFERENCES aircraft(id) ON DELETE SET NULL,
    FOREIGN KEY (created_by)  REFERENCES users(id)    ON DELETE SET NULL,
    INDEX idx_fact_aircraft (aircraft_id),
    INDEX idx_fact_active   (is_active)
) ENGINE=InnoDB;

-- ─────────────────────────────────────────────
-- Geocoding table for proximity lookups
-- Stores zip/postal codes and city names with coordinates
-- ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS zip_codes (
    zip_code    VARCHAR(20) PRIMARY KEY,
    city        VARCHAR(100) NOT NULL,
    state       VARCHAR(100) NOT NULL,
    country     VARCHAR(100) NOT NULL DEFAULT 'United States',
    latitude    DECIMAL(10,7) NOT NULL,
    longitude   DECIMAL(10,7) NOT NULL,
    INDEX idx_city (city),
    INDEX idx_country (country)
) ENGINE=InnoDB;

-- Sourced airframe milestones. Run once on an existing database before deploying
-- the history feature. Existing aircraft and exhibit records are unchanged.
CREATE TABLE IF NOT EXISTS aircraft_history_events (
    id INT AUTO_INCREMENT PRIMARY KEY,
    aircraft_id INT NOT NULL,
    event_type VARCHAR(30) NOT NULL DEFAULT 'other',
    title VARCHAR(200) NOT NULL,
    description TEXT,
    event_year INT,
    event_month INT,
    event_day INT,
    is_approximate BOOLEAN NOT NULL DEFAULT FALSE,
    operator VARCHAR(200),
    location VARCHAR(200),
    registration VARCHAR(80),
    source_name VARCHAR(300),
    source_url VARCHAR(1000),
    is_published BOOLEAN NOT NULL DEFAULT TRUE,
    created_by INT,
    updated_by INT,
    created_at DATETIME DEFAULT CURRENT_TIMESTAMP,
    updated_at DATETIME DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (aircraft_id) REFERENCES aircraft(id) ON DELETE CASCADE,
    FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL,
    FOREIGN KEY (updated_by) REFERENCES users(id) ON DELETE SET NULL,
    INDEX ix_aircraft_history_events_aircraft_id (aircraft_id)
) ENGINE=InnoDB;

-- ─────────────────────────────────────────────
-- Sources and citations — where each record came from.
-- See migrate_sources.sql for the column notes and citations.py.
-- ─────────────────────────────────────────────
CREATE TABLE IF NOT EXISTS sources (
    id            INT AUTO_INCREMENT PRIMARY KEY,
    slug          VARCHAR(80)  NOT NULL,
    name          VARCHAR(200) NOT NULL,
    publisher     VARCHAR(200) DEFAULT NULL,
    homepage_url  VARCHAR(500) DEFAULT NULL,
    -- registry, database, museum, official, reference, imagery, photo,
    -- news, survey, other -- SOURCE_KINDS in models.py is authoritative.
    kind          VARCHAR(20)  NOT NULL DEFAULT 'other',
    notes         TEXT         DEFAULT NULL,
    created_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_source_slug (slug)
) ENGINE=InnoDB;

-- basis: 'record' = consulted for this record; 'batch' = the record came
-- from a research batch that used this source. source_date is ISO-8601
-- truncated to known precision (YYYY / YYYY-MM / YYYY-MM-DD).
-- citation_key = sha1(source_id|url|lower(title)|basis), so re-sending a
-- citation updates it in place instead of duplicating it.
CREATE TABLE IF NOT EXISTS aircraft_citations (
    id            INT AUTO_INCREMENT PRIMARY KEY,
    aircraft_id   INT           NOT NULL,
    source_id     INT           NOT NULL,
    url           VARCHAR(1000) DEFAULT NULL,
    title         VARCHAR(300)  DEFAULT NULL,
    source_date   VARCHAR(10)   DEFAULT NULL,
    basis         VARCHAR(10)   NOT NULL DEFAULT 'record',
    position      INT           NOT NULL DEFAULT 0,
    citation_key  CHAR(40)      NOT NULL,
    created_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (aircraft_id) REFERENCES aircraft(id) ON DELETE CASCADE,
    FOREIGN KEY (source_id)   REFERENCES sources(id)  ON DELETE RESTRICT,
    UNIQUE KEY uq_aircraft_citation (aircraft_id, citation_key),
    INDEX idx_aircraft_citation_source (source_id)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS museum_citations (
    id            INT AUTO_INCREMENT PRIMARY KEY,
    museum_id     INT           NOT NULL,
    source_id     INT           NOT NULL,
    url           VARCHAR(1000) DEFAULT NULL,
    title         VARCHAR(300)  DEFAULT NULL,
    source_date   VARCHAR(10)   DEFAULT NULL,
    basis         VARCHAR(10)   NOT NULL DEFAULT 'record',
    position      INT           NOT NULL DEFAULT 0,
    citation_key  CHAR(40)      NOT NULL,
    created_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (museum_id) REFERENCES museums(id) ON DELETE CASCADE,
    FOREIGN KEY (source_id) REFERENCES sources(id) ON DELETE RESTRICT,
    UNIQUE KEY uq_museum_citation (museum_id, citation_key),
    INDEX idx_museum_citation_source (source_id)
) ENGINE=InnoDB;

-- Learn: type histories (migrate_type_histories.sql)
CREATE TABLE IF NOT EXISTS type_histories (
    id               INT AUTO_INCREMENT PRIMARY KEY,
    aircraft_type_id INT          NOT NULL,
    summary          TEXT         NOT NULL,
    status           VARCHAR(10)  NOT NULL DEFAULT 'draft',
    created_by       INT          DEFAULT NULL,
    updated_by       INT          DEFAULT NULL,
    created_at       TIMESTAMP    DEFAULT CURRENT_TIMESTAMP,
    updated_at       TIMESTAMP    DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY uq_type_history_type (aircraft_type_id),
    INDEX idx_type_history_status (status),
    FOREIGN KEY (aircraft_type_id) REFERENCES aircraft_types(id) ON DELETE CASCADE,
    FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL,
    FOREIGN KEY (updated_by) REFERENCES users(id) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS type_history_sections (
    id          INT AUTO_INCREMENT PRIMARY KEY,
    history_id  INT          NOT NULL,
    position    INT          NOT NULL DEFAULT 0,
    heading     VARCHAR(120) NOT NULL,
    body        TEXT         NOT NULL,
    INDEX idx_ths_history (history_id, position),
    FOREIGN KEY (history_id) REFERENCES type_histories(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS type_history_citations (
    id             INT AUTO_INCREMENT PRIMARY KEY,
    history_id     INT           NOT NULL,
    source_id      INT           NOT NULL,
    url            VARCHAR(1000) DEFAULT NULL,
    title          VARCHAR(300)  DEFAULT NULL,
    source_date    VARCHAR(10)   DEFAULT NULL,
    basis          VARCHAR(10)   NOT NULL DEFAULT 'record',
    position       INT           NOT NULL DEFAULT 0,
    citation_key   CHAR(40)      NOT NULL,
    created_at     TIMESTAMP     DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_type_history_citation (history_id, citation_key),
    INDEX idx_thc_source (source_id),
    FOREIGN KEY (history_id) REFERENCES type_histories(id) ON DELETE CASCADE,
    FOREIGN KEY (source_id)  REFERENCES sources(id)        ON DELETE RESTRICT
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

