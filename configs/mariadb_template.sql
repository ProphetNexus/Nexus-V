CREATE DATABASE IF NOT EXISTS `CVE_DB`
CHARACTER SET utf8mb4
COLLATE utf8mb4_unicode_ci;

USE `CVE_DB`;

SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci;
SET collation_connection = 'utf8mb4_unicode_ci';


CREATE TABLE IF NOT EXISTS `sync_state` (
    `sync_key` VARCHAR(64) NOT NULL DEFAULT 'nvd_cves',
    `last_run_at` DATETIME NOT NULL DEFAULT '1970-01-01 00:00:00',
    `last_window_end` DATETIME NOT NULL DEFAULT '1970-01-01 00:00:00',
    `last_mode` VARCHAR(32) NOT NULL DEFAULT 'lastmod',
    `records_processed` INT UNSIGNED NOT NULL DEFAULT 0,
    `status` VARCHAR(32) NOT NULL DEFAULT 'idle',
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`sync_key`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `cves` (
    `cve_id` VARCHAR(25) NOT NULL,
    `vuln_status` ENUM('Received', 'Awaiting Analysis', 'Undergoing Analysis', 'Analyzed', 'Modified', 'Rejected', 'Deferred') NOT NULL DEFAULT 'Received',
    `published` DATETIME NOT NULL DEFAULT '1970-01-01 00:00:00',
    `last_modified` DATETIME NOT NULL DEFAULT '1970-01-01 00:00:00',
    `cisa_kev_date` DATE NOT NULL DEFAULT '1970-01-01',
    `cisa_action` TEXT NOT NULL,
    `cisa_vulnerability_name` VARCHAR(255) NOT NULL DEFAULT 'NONE',
    `source_identifier` VARCHAR(255) NOT NULL DEFAULT 'NVD',
    `source_type` VARCHAR(50) NOT NULL DEFAULT 'Secondary',
    `description` LONGTEXT NOT NULL,
    `weaknesses` TEXT NOT NULL,
    `references_urls` TEXT NOT NULL,
    `vendor_comments_json` JSON NOT NULL,
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`cve_id`),
    INDEX `idx_published_status` (`published`, `vuln_status`),
    INDEX `idx_last_mod` (`last_modified`),
    INDEX `idx_cisa_kev` (`cisa_kev_date`),
    FULLTEXT INDEX `idx_description_search` (`description`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `cve_metrics` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `cve_id` VARCHAR(25) NOT NULL,
    `metric_type` VARCHAR(32) NOT NULL DEFAULT 'UNKNOWN',
    `source` VARCHAR(255) NOT NULL DEFAULT 'UNKNOWN',
    `metric_role_or_type` VARCHAR(64) NOT NULL DEFAULT 'UNKNOWN',
    `is_primary` TINYINT(1) NOT NULL DEFAULT 0,
    `cvss_version` VARCHAR(16) NOT NULL DEFAULT 'NONE',
    `access_vector` VARCHAR(32) NOT NULL DEFAULT 'NONE',
    `base_score` DECIMAL(3, 1) NOT NULL DEFAULT 0.0,
    `severity` VARCHAR(32) NOT NULL DEFAULT 'NONE',
    `vector_string` VARCHAR(255) NOT NULL DEFAULT 'NONE',
    `exploitability_score` DECIMAL(3, 1) NOT NULL DEFAULT 0.0,
    `impact_score` DECIMAL(3, 1) NOT NULL DEFAULT 0.0,
    `ssvc_exploitation` VARCHAR(64) NOT NULL DEFAULT 'NONE',
    `ssvc_automatable` VARCHAR(64) NOT NULL DEFAULT 'NONE',
    `ssvc_technical_impact` VARCHAR(64) NOT NULL DEFAULT 'NONE',
    CONSTRAINT `fk_metrics_cve` FOREIGN KEY (`cve_id`) REFERENCES `cves` (`cve_id`) ON DELETE CASCADE,
    UNIQUE KEY `unique_cve_metric_entry` (`cve_id`, `metric_type`, `source`(128), `metric_role_or_type`(64)),
    INDEX `idx_metrics_cve_type` (`cve_id`, `metric_type`),
    INDEX `idx_metrics_cve_primary` (`cve_id`, `is_primary`, `base_score`),
    INDEX `idx_metrics_severity_score` (`severity`, `base_score`),
    INDEX `idx_metrics_access_vector` (`access_vector`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `cve_vendor_comments` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `cve_id` VARCHAR(25) NOT NULL,
    `organization` VARCHAR(255) NOT NULL DEFAULT 'UNKNOWN',
    `comment` LONGTEXT NOT NULL,
    `last_modified` DATETIME NOT NULL DEFAULT '1970-01-01 00:00:00',
    CONSTRAINT `fk_vc_cve` FOREIGN KEY (`cve_id`) REFERENCES `cves` (`cve_id`) ON DELETE CASCADE,
    UNIQUE KEY `unique_vc_entry` (`cve_id`, `organization`(128), `last_modified`),
    INDEX `idx_vc_cve` (`cve_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `cve_affected_products` (
    `id` BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    `cve_id` VARCHAR(25) NOT NULL,
    `cpe_string` VARCHAR(512) NOT NULL DEFAULT 'NONE',
    `vulnerable` TINYINT(1) NOT NULL DEFAULT 0,
    `match_criteria_id` VARCHAR(64) NOT NULL DEFAULT 'NONE',
    `config_operator` VARCHAR(16) NOT NULL DEFAULT 'OR',
    `version_start_including` VARCHAR(100) NOT NULL DEFAULT 'NONE',
    `version_start_excluding` VARCHAR(100) NOT NULL DEFAULT 'NONE',
    `version_end_excluding` VARCHAR(100) NOT NULL DEFAULT 'NONE',
    `version_end_including` VARCHAR(100) NOT NULL DEFAULT 'NONE',
    `created_at` DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT `fk_cve_id` FOREIGN KEY (`cve_id`) REFERENCES `cves` (`cve_id`) ON DELETE CASCADE,
    UNIQUE KEY `unique_cve_product` (`cve_id`, `cpe_string`(255), `match_criteria_id`(64)),
    INDEX `idx_cpe_lookup` (`cpe_string`(255)),
    FULLTEXT INDEX `idx_cpe_ft` (`cpe_string`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `cases` (
    `case_id` VARCHAR(36) NOT NULL,
    `name` VARCHAR(255) NOT NULL DEFAULT 'Untitled Case',
    `description` TEXT NOT NULL,
    `status` ENUM('active', 'completed', 'archived') NOT NULL DEFAULT 'active',
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    PRIMARY KEY (`case_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `tool_execution_records` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `case_id` VARCHAR(36) NOT NULL,
    `agent_id` VARCHAR(100) NOT NULL DEFAULT 'UNKNOWN',
    `tool_name` VARCHAR(255) NOT NULL DEFAULT 'UNKNOWN',
    `description` TEXT NOT NULL,
    `arguments` JSON NOT NULL,
    `execution_start` DATETIME(6) NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    `execution_end` DATETIME(6) NOT NULL DEFAULT '1970-01-01 00:00:00.000000',
    `exit_code` INT NOT NULL DEFAULT 0,
    `stdout` LONGTEXT NOT NULL,
    `stderr` LONGTEXT NOT NULL,
    `status` ENUM('success', 'failed', 'timeout', 'running') NOT NULL DEFAULT 'running',
    CONSTRAINT `fk_tool_case` FOREIGN KEY (`case_id`) REFERENCES `cases` (`case_id`) ON DELETE CASCADE,
    INDEX `idx_case_tool` (`case_id`, `tool_name`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `agent_handoff_records` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `case_id` VARCHAR(36) NOT NULL,
    `source_agent` VARCHAR(100) NOT NULL DEFAULT 'UNKNOWN',
    `target_agent` VARCHAR(100) NOT NULL DEFAULT 'UNKNOWN',
    `handoff_payload` JSON NOT NULL,
    `decision_notes` TEXT NOT NULL,
    `timestamp` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    `parent_handoff_id` INT NOT NULL DEFAULT 0,
    CONSTRAINT `fk_handoff_case` FOREIGN KEY (`case_id`) REFERENCES `cases` (`case_id`) ON DELETE CASCADE,
    INDEX `idx_case_handoff` (`case_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `claim_verification_records` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `case_id` VARCHAR(36) NOT NULL,
    `agent_id` VARCHAR(100) NOT NULL DEFAULT 'UNKNOWN',
    `claim_type` VARCHAR(100) NOT NULL DEFAULT 'GENERAL',
    `claim_text` TEXT NOT NULL,
    `confidence_score` DECIMAL(3, 2) NOT NULL DEFAULT 0.00,
    `evidence_references` JSON NOT NULL,
    `verification_status` ENUM('unverified', 'supported', 'contradicted', 'uncertain') NOT NULL DEFAULT 'unverified',
    `verification_rationale` TEXT NOT NULL,
    `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    CONSTRAINT `fk_claim_case` FOREIGN KEY (`case_id`) REFERENCES `cases` (`case_id`) ON DELETE CASCADE,
    INDEX `idx_case_claim` (`case_id`),
    INDEX `idx_verification` (`verification_status`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `attack_tactics` (
    `tactic_id` VARCHAR(20) NOT NULL,
    `name` VARCHAR(255) NOT NULL DEFAULT 'UNKNOWN',
    `description` TEXT NOT NULL,
    `url` VARCHAR(255) NOT NULL DEFAULT 'NONE',
    PRIMARY KEY (`tactic_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;


CREATE TABLE IF NOT EXISTS `attack_techniques` (
    `technique_id` VARCHAR(20) NOT NULL,
    `name` VARCHAR(255) NOT NULL DEFAULT 'UNKNOWN',
    `description` TEXT NOT NULL,
    `url` VARCHAR(255) NOT NULL DEFAULT 'NONE',
    `parent_technique_id` VARCHAR(20) NOT NULL DEFAULT 'NONE',
    PRIMARY KEY (`technique_id`)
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
    SUBSTRING_INDEX(SUBSTRING_INDEX(`cpe_string`, _utf8mb4 ':' COLLATE utf8mb4_unicode_ci, 4), _utf8mb4 ':' COLLATE utf8mb4_unicode_ci, -1) AS `vendor`,
    SUBSTRING_INDEX(SUBSTRING_INDEX(`cpe_string`, _utf8mb4 ':' COLLATE utf8mb4_unicode_ci, 5), _utf8mb4 ':' COLLATE utf8mb4_unicode_ci, -1) AS `product`,
    `cpe_string`,
    `vulnerable`,
    `match_criteria_id`,
    `config_operator`,
    `version_start_including`,
    `version_start_excluding`,
    `version_end_excluding`,
    `version_end_including`,
    COALESCE(
        NULLIF(`version_start_including`, _utf8mb4 'NONE' COLLATE utf8mb4_unicode_ci),
        NULLIF(`version_start_excluding`, _utf8mb4 'NONE' COLLATE utf8mb4_unicode_ci),
        _utf8mb4 'NONE' COLLATE utf8mb4_unicode_ci
    ) AS `version_start`,
    COALESCE(
        NULLIF(`version_end_excluding`, _utf8mb4 'NONE' COLLATE utf8mb4_unicode_ci),
        NULLIF(`version_end_including`, _utf8mb4 'NONE' COLLATE utf8mb4_unicode_ci),
        _utf8mb4 'NONE' COLLATE utf8mb4_unicode_ci
    ) AS `version_end`,
    CASE
        WHEN `version_end_excluding` <> _utf8mb4 'NONE' COLLATE utf8mb4_unicode_ci THEN _utf8mb4 'excluding' COLLATE utf8mb4_unicode_ci
        WHEN `version_end_including` <> _utf8mb4 'NONE' COLLATE utf8mb4_unicode_ci THEN _utf8mb4 'including' COLLATE utf8mb4_unicode_ci
        ELSE _utf8mb4 'none' COLLATE utf8mb4_unicode_ci
    END AS `boundary_type`
FROM `cve_affected_products`;


CREATE OR REPLACE VIEW `v_cve_primary_cwe` AS
SELECT
    c.`cve_id`,
    TRIM(SUBSTRING_INDEX(c.`weaknesses`, _utf8mb4 ',' COLLATE utf8mb4_unicode_ci, 1)) AS `cwe`,
    c.`published`,
    c.`description`,
    c.`vuln_status`
FROM `cves` c
WHERE c.`weaknesses` <> _utf8mb4 '' COLLATE utf8mb4_unicode_ci
  AND c.`weaknesses` <> _utf8mb4 'NONE' COLLATE utf8mb4_unicode_ci;