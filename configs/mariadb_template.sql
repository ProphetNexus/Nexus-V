CREATE DATABASE IF NOT EXISTS `CVE_DB`
CHARACTER SET utf8mb4
COLLATE utf8mb4_unicode_ci;

USE `CVE_DB`;


CREATE TABLE IF NOT EXISTS `sync_state` (
    `sync_key` VARCHAR(64) NOT NULL,
    `last_run_at` DATETIME NULL,
    `last_window_end` DATETIME NULL,
    `last_mode` VARCHAR(32) NULL,
    `records_processed` INT UNSIGNED DEFAULT 0,
    `status` VARCHAR(32) DEFAULT 'idle',
    `updated_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`sync_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `cves` (
    `cve_id` VARCHAR(25) NOT NULL,
    `vuln_status` ENUM('Received', 'Awaiting Analysis', 'Undergoing Analysis', 'Analyzed', 'Modified', 'Rejected', 'Deferred') DEFAULT 'Received',
    `published` DATETIME NOT NULL,
    `last_modified` DATETIME NOT NULL,
    `cvss_version` ENUM('V2.0', 'V3.0', 'V3.1', 'V4.0') DEFAULT 'V3.1',
    `score` DECIMAL(3, 1) NULL,
    `severity` ENUM('NONE', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL') DEFAULT 'NONE',
    `cvss_vector` VARCHAR(255) NULL,
    `exploitability_score` DECIMAL(3, 1) NULL,
    `impact_score` DECIMAL(3, 1) NULL,
    `ssvc_exploitation` VARCHAR(64) NULL,
    `ssvc_automatable` VARCHAR(64) NULL,
    `ssvc_technical_impact` VARCHAR(64) NULL,
    `ssvc_role` VARCHAR(64) NULL,
    `ssvc_version` VARCHAR(32) NULL,
    `cisa_kev_date` DATE NULL,
    `cisa_action` TEXT NULL,
    `cisa_vulnerability_name` VARCHAR(255) NULL,
    `source_identifier` VARCHAR(255) NULL,
    `source_type` VARCHAR(50) NULL,
    `description` LONGTEXT NULL,
    `weaknesses` TEXT NULL,
    `references_urls` TEXT NULL,
    `vendor_comments_json` JSON NULL,
    `updated_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`cve_id`),
    INDEX `idx_published_severity` (`published`, `severity`),
    INDEX `idx_last_mod` (`last_modified`),
    INDEX `idx_cisa_kev` (`cisa_kev_date`),
    FULLTEXT INDEX `idx_description_search` (`description`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `cve_metrics` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `cve_id` VARCHAR(25) NOT NULL,
    `metric_type` VARCHAR(32) NOT NULL,
    `source` VARCHAR(255) NULL,
    `metric_role_or_type` VARCHAR(64) NULL,
    `cvss_version` VARCHAR(16) NULL,
    `base_score` DECIMAL(3, 1) NULL,
    `severity` VARCHAR(32) NULL,
    `vector_string` VARCHAR(255) NULL,
    `exploitability_score` DECIMAL(3, 1) NULL,
    `impact_score` DECIMAL(3, 1) NULL,
    `raw_json` JSON NOT NULL,
    CONSTRAINT `fk_metrics_cve` FOREIGN KEY (`cve_id`) REFERENCES `cves` (`cve_id`) ON DELETE CASCADE,
    UNIQUE KEY `unique_cve_metric_entry` (`cve_id`, `metric_type`, `source`(128), `metric_role_or_type`(64)),
    INDEX `idx_metrics_cve_type` (`cve_id`, `metric_type`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `cve_vendor_comments` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `cve_id` VARCHAR(25) NOT NULL,
    `organization` VARCHAR(255) NULL,
    `comment` LONGTEXT NOT NULL,
    `last_modified` DATETIME NULL,
    CONSTRAINT `fk_vc_cve` FOREIGN KEY (`cve_id`) REFERENCES `cves` (`cve_id`) ON DELETE CASCADE,
    UNIQUE KEY `unique_vc_entry` (`cve_id`, `organization`(128), `last_modified`),
    INDEX `idx_vc_cve` (`cve_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `cve_affected_products` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `cve_id` VARCHAR(25) NOT NULL,
    `cpe_string` VARCHAR(512) NOT NULL,
    `vulnerable` TINYINT(1) NULL,
    `match_criteria_id` VARCHAR(64) NULL,
    `config_operator` VARCHAR(16) NULL,
    `version_start_including` VARCHAR(100) NULL,
    `version_start_excluding` VARCHAR(100) NULL,
    `version_end_excluding` VARCHAR(100) NULL,
    `version_end_including` VARCHAR(100) NULL,
    `created_at` DATETIME DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT `fk_cve_id` FOREIGN KEY (`cve_id`) REFERENCES `cves` (`cve_id`) ON DELETE CASCADE,
    UNIQUE KEY `unique_cve_product` (`cve_id`, `cpe_string`(255), `match_criteria_id`(64)),
    INDEX `idx_cpe_lookup` (`cpe_string`(255)),
    FULLTEXT INDEX `idx_cpe_ft` (`cpe_string`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `cases` (
    `case_id` VARCHAR(36) NOT NULL,
    `name` VARCHAR(255) NOT NULL,
    `description` TEXT NULL,
    `status` ENUM('active', 'completed', 'archived') DEFAULT 'active',
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`case_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `tool_execution_records` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `case_id` VARCHAR(36) NOT NULL,
    `agent_id` VARCHAR(100) NULL,
    `tool_name` VARCHAR(255) NOT NULL,
    `description` TEXT NULL,
    `arguments` JSON NULL,
    `execution_start` DATETIME(6) DEFAULT CURRENT_TIMESTAMP(6),
    `execution_end` DATETIME(6) NULL,
    `exit_code` INT NULL,
    `stdout` LONGTEXT NULL,
    `stderr` LONGTEXT NULL,
    `status` ENUM('success', 'failed', 'timeout', 'running') DEFAULT 'running',
    CONSTRAINT `fk_tool_case` FOREIGN KEY (`case_id`) REFERENCES `cases` (`case_id`) ON DELETE CASCADE,
    INDEX `idx_case_tool` (`case_id`, `tool_name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `agent_handoff_records` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `case_id` VARCHAR(36) NOT NULL,
    `source_agent` VARCHAR(100) NOT NULL,
    `target_agent` VARCHAR(100) NOT NULL,
    `handoff_payload` JSON NULL,
    `decision_notes` TEXT NULL,
    `timestamp` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    `parent_handoff_id` INT NULL,
    CONSTRAINT `fk_handoff_case` FOREIGN KEY (`case_id`) REFERENCES `cases` (`case_id`) ON DELETE CASCADE,
    CONSTRAINT `fk_handoff_parent` FOREIGN KEY (`parent_handoff_id`) REFERENCES `agent_handoff_records` (`id`) ON DELETE SET NULL,
    INDEX `idx_case_handoff` (`case_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `claim_verification_records` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `case_id` VARCHAR(36) NOT NULL,
    `agent_id` VARCHAR(100) NOT NULL,
    `claim_type` VARCHAR(100) NULL,
    `claim_text` TEXT NOT NULL,
    `confidence_score` DECIMAL(3, 2) NULL,
    `evidence_references` JSON NULL,
    `verification_status` ENUM('unverified', 'supported', 'contradicted', 'uncertain') DEFAULT 'unverified',
    `verification_rationale` TEXT NULL,
    `created_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT `fk_claim_case` FOREIGN KEY (`case_id`) REFERENCES `cases` (`case_id`) ON DELETE CASCADE,
    INDEX `idx_case_claim` (`case_id`),
    INDEX `idx_verification` (`verification_status`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `attack_tactics` (
    `tactic_id` VARCHAR(20) NOT NULL,
    `name` VARCHAR(255) NOT NULL,
    `description` TEXT NULL,
    `url` VARCHAR(255) NULL,
    PRIMARY KEY (`tactic_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `attack_techniques` (
    `technique_id` VARCHAR(20) NOT NULL,
    `name` VARCHAR(255) NOT NULL,
    `description` TEXT NULL,
    `url` VARCHAR(255) NULL,
    `parent_technique_id` VARCHAR(20) NULL,
    PRIMARY KEY (`technique_id`),
    CONSTRAINT `fk_parent_technique` FOREIGN KEY (`parent_technique_id`) REFERENCES `attack_techniques` (`technique_id`) ON DELETE SET NULL
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `technique_tactics` (
    `technique_id` VARCHAR(20) NOT NULL,
    `tactic_id` VARCHAR(20) NOT NULL,
    PRIMARY KEY (`technique_id`, `tactic_id`),
    CONSTRAINT `fk_tt_technique` FOREIGN KEY (`technique_id`) REFERENCES `attack_techniques` (`technique_id`) ON DELETE CASCADE,
    CONSTRAINT `fk_tt_tactic` FOREIGN KEY (`tactic_id`) REFERENCES `attack_tactics` (`tactic_id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE OR REPLACE VIEW `v_cve_products` AS
SELECT
    `id`,
    `cve_id`,
    SUBSTRING_INDEX(SUBSTRING_INDEX(`cpe_string`, ':', 4), ':', -1) AS `vendor`,
    SUBSTRING_INDEX(SUBSTRING_INDEX(`cpe_string`, ':', 5), ':', -1) AS `product`,
    `cpe_string`,
    `vulnerable`,
    `match_criteria_id`,
    `config_operator`,
    COALESCE(`version_start_including`, `version_start_excluding`) AS `version_start`,
    COALESCE(`version_end_excluding`, `version_end_including`) AS `version_end`,
    CASE
        WHEN `version_end_excluding` IS NOT NULL THEN 'excluding'
        WHEN `version_end_including` IS NOT NULL THEN 'including'
        ELSE NULL
    END AS `boundary_type`
FROM `cve_affected_products`;


CREATE OR REPLACE VIEW `v_cve_primary_cwe` AS
SELECT
    `cve_id`,
    TRIM(SUBSTRING_INDEX(`weaknesses`, ',', 1)) AS `cwe`,
    `published`,
    `score`,
    `severity`,
    `description`,
    `vuln_status`
FROM `cves`
WHERE `weaknesses` IS NOT NULL
  AND TRIM(`weaknesses`) <> '';