"""Tests for pure-Python YAML parser and Compose audit rules."""

from dock_vet.rules_compose import evaluate_compose
from dock_vet.yaml_mini import parse_yaml


def test_yaml_mini_anchors_merges_and_flow():
    yml = """
x-common: &common
  restart: unless-stopped
  security_opt:
    - "no-new-privileges:true"

services:
  web:
    <<: *common
    image: nginx:1.27
    ports: ["8080:80"]
    environment: {APP_ENV: prod}
"""
    doc = parse_yaml(yml)
    web = doc.data["services"]["web"]
    assert web["restart"] == "unless-stopped"
    assert web["security_opt"] == ["no-new-privileges:true"]
    assert web["ports"] == ["8080:80"]
    assert web["environment"] == {"APP_ENV": "prod"}
    assert doc.line_of("services.web.image") == 10


def test_compose_rules_detect_security_and_cycle_issues():
    compose = """
services:
  api:
    image: myorg/api:latest
    privileged: true
    network_mode: host
    cap_add:
      - SYS_ADMIN
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /etc:/host_etc:ro
    environment:
      - DB_PASSWORD=hardcoded_pw
      - SAFE_VAR=${FROM_ENV}
    depends_on:
      - db
  db:
    image: postgres:16
    ports:
      - "5432:5432"
    depends_on:
      api:
        condition: service_started
"""
    doc = parse_yaml(compose)
    findings, report = evaluate_compose(doc, "compose.yaml")
    rule_ids = {f.rule_id for f in findings}
    assert "DV-CMP-001" in rule_ids  # privileged
    assert "DV-CMP-002" in rule_ids  # SYS_ADMIN
    assert "DV-CMP-003" in rule_ids  # network_mode: host
    assert "DV-CMP-004" in rule_ids  # docker.sock
    assert "DV-CMP-005" in rule_ids  # /etc mount
    assert "DV-CMP-006" in rule_ids  # DB_PASSWORD
    assert "DV-CMP-007" in rule_ids  # missing no-new-privileges
    assert "DV-CMP-011" in rule_ids  # :latest
    assert "DV-CMP-012" in rule_ids  # 5432 on 0.0.0.0
    assert "DV-CMP-013" in rule_ids  # circular depends_on
    assert len(report.cycles) == 1
