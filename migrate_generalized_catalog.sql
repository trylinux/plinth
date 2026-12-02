-- Add non-aircraft objects and their museum links to an existing database.
-- Run against the application's database before deploying the catalog API.
-- Safe to rerun. The catalog API reads aircraft from their original tables.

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
