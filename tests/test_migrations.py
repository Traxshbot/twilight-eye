from __future__ import annotations

import sqlite3

import pytest

from twilight.core.config import Settings
from twilight.core.database import Database


@pytest.mark.asyncio
async def test_legacy_sqlite_schema_is_migrated_without_data_loss(tmp_path):
    path = tmp_path / "legacy.db"
    connection = sqlite3.connect(path)
    try:
        connection.executescript(
            """
            CREATE TABLE scans (
                id VARCHAR(36) PRIMARY KEY,
                target VARCHAR(253) NOT NULL,
                status VARCHAR(20) NOT NULL,
                use_ai BOOLEAN NOT NULL DEFAULT 0,
                deep BOOLEAN NOT NULL DEFAULT 0,
                brute BOOLEAN NOT NULL DEFAULT 0,
                exposure VARCHAR(16) NOT NULL DEFAULT 'external',
                created_at DATETIME NOT NULL,
                started_at DATETIME,
                finished_at DATETIME,
                error TEXT,
                stats JSON NOT NULL DEFAULT '{}'
            );
            CREATE TABLE subdomains (
                id INTEGER PRIMARY KEY,
                scan_id VARCHAR(36) NOT NULL,
                name VARCHAR(253) NOT NULL,
                sources JSON NOT NULL DEFAULT '[]',
                wildcard BOOLEAN NOT NULL DEFAULT 0,
                resolved BOOLEAN NOT NULL DEFAULT 0,
                created_at DATETIME NOT NULL
            );
            CREATE TABLE ips (
                id INTEGER PRIMARY KEY,
                scan_id VARCHAR(36) NOT NULL,
                address VARCHAR(64) NOT NULL,
                version INTEGER NOT NULL DEFAULT 4
            );
            CREATE TABLE vulnerabilities (
                id INTEGER PRIMARY KEY,
                scan_id VARCHAR(36) NOT NULL,
                technology_id INTEGER NOT NULL,
                cve_id VARCHAR(32) NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                cvss_score FLOAT,
                cvss_vector VARCHAR(256),
                cvss_severity VARCHAR(16) NOT NULL DEFAULT 'none',
                cwe JSON NOT NULL DEFAULT '[]',
                published VARCHAR(32),
                modified VARCHAR(32),
                epss_score FLOAT,
                epss_percentile FLOAT,
                kev BOOLEAN NOT NULL DEFAULT 0,
                kev_due_date VARCHAR(32),
                kev_required_action TEXT,
                tri FLOAT NOT NULL DEFAULT 0,
                tri_severity VARCHAR(16) NOT NULL DEFAULT 'none',
                "references" JSON NOT NULL DEFAULT '[]',
                match_evidence JSON NOT NULL DEFAULT '[]',
                ai_applicable BOOLEAN,
                ai_confidence FLOAT,
                ai_verdict VARCHAR(32),
                ai_reasoning TEXT,
                ai_recommendation TEXT
            );
            INSERT INTO scans (id, target, status, created_at, stats)
            VALUES ('old-scan', 'legacy.example.com', 'completed', '2024-01-01', '{}');
            """
        )
        connection.commit()
    finally:
        connection.close()

    settings = Settings(
        db_path=path,
        certspotter_enabled=False,
        passive_osint_enabled=False,
        enrichment_enabled=False,
    )
    database = Database(settings)
    await database.init()
    await database.dispose()

    connection = sqlite3.connect(path)
    try:
        columns = {
            row[1]
            for row in connection.execute("PRAGMA table_info(scans)").fetchall()
        }
        assert "osint" in columns
        for table in ("subdomains", "ips"):
            columns = {
                row[1]
                for row in connection.execute(f"PRAGMA table_info({table})").fetchall()
            }
            assert "osint" in columns
        vuln_columns = {
            row[1]
            for row in connection.execute("PRAGMA table_info(vulnerabilities)").fetchall()
        }
        assert "reference_tags" in vuln_columns
        assert "has_public_poc_ref" in vuln_columns
        triage_columns = {
            row[1]
            for row in connection.execute("PRAGMA table_info(cve_triage)").fetchall()
        }
        assert {"target", "cpe_or_product", "cve_id", "status", "note", "updated_at"} <= triage_columns
        row = connection.execute(
            "SELECT target, osint FROM scans WHERE id = 'old-scan'"
        ).fetchone()
        assert row[0] == "legacy.example.com"
        assert row[1] in ("{}", None)
    finally:
        connection.close()
