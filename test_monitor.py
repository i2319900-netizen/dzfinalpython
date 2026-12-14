"""Тесты функций monitor.py.

Запуск из папки репозитория: python -m unittest -v test_monitor
"""
import copy
import gzip
import json
import logging
import os
import tempfile
import unittest

import pandas as pd

import monitor

# предупреждения monitor.py в выводе тестов не нужны
logging.disable(logging.CRITICAL)

ALERT = {"timestamp": "2016-08-10T15:36:48.130747-0600",
         "event_type": "alert", "src_ip": "40.80.148.42",
         "dest_ip": "192.168.250.70",
         "alert": {"signature": "GPL WEB_SERVER 403 Forbidden",
                   "severity": 2}}
DNS = {"timestamp": "2016-08-10T15:36:48.130747-0600",
       "event_type": "dns", "src_ip": "192.168.250.40",
       "dest_ip": "192.168.250.20",
       "dns": {"type": "query", "id": 4567}}


def alert(src_ip, signature):
    """Словарь алерта в том виде, в каком его собирает read_suricata."""
    return {"timestamp": ALERT["timestamp"], "src_ip": src_ip,
            "dest_ip": "192.168.250.70", "signature": signature,
            "severity": 1}


def dns_row(src_ip, dns_type, dns_id="1", rcode="NOERROR"):
    """Словарь DNS-события в том виде, в каком его собирает read_suricata."""
    return {"src_ip": src_ip, "dest_ip": src_ip, "dns_type": dns_type,
            "rcode": rcode, "dns_id": dns_id,
            "time": "2016-08-10T15:36:48.130747-0600"}


class FindCveTest(unittest.TestCase):
    def test_numbers_from_signatures(self):
        signatures = [
            "ET WEB_SERVER Possible CVE-2014-6271 Attempt",
            "GPL WEB_SERVER 403 Forbidden",
            "ET WEB_SERVER Possible Oracle Reports Forms RCE CVE-2012-3152",
            "ET WEB_SERVER Possible CVE-2014-6271 Attempt in Headers",
        ]
        self.assertEqual(monitor.find_cve(signatures),
                         ["CVE-2014-6271", "CVE-2012-3152"])


class ReadSuricataTest(unittest.TestCase):
    def read_lines(self, lines):
        """Пишет строки во временный лог и читает его через monitor."""
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "eve.json")
            with open(path, "w", encoding="utf-8") as file:
                file.write("\n".join(lines) + "\n")
            return monitor.read_suricata(path)

    def test_broken_lines_are_skipped(self):
        http = dict(ALERT, event_type="http")
        no_alert = {name: ALERT[name] for name in
                    ("timestamp", "event_type", "src_ip", "dest_ip")}
        alerts, dns_events = self.read_lines([
            json.dumps(ALERT), "{это не JSON", "", json.dumps(http),
            json.dumps(no_alert), json.dumps(DNS)])
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["src_ip"], "40.80.148.42")
        self.assertEqual(len(dns_events), 1)
        self.assertEqual(dns_events[0]["dns_id"], 4567)

    def test_splunk_export(self):
        line = json.dumps({"result": {"_raw": json.dumps(ALERT)}})
        alerts, dns_events = self.read_lines([line])
        self.assertEqual(len(alerts), 1)
        self.assertEqual(dns_events, [])

    def test_gz_log(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "eve.json.gz")
            with gzip.open(path, "wt", encoding="utf-8") as file:
                file.write(json.dumps(ALERT) + "\n" + json.dumps(DNS)
                           + "\n")
            alerts, dns_events = monitor.read_suricata(path)
        self.assertEqual((len(alerts), len(dns_events)), (1, 1))

    def test_missing_file(self):
        with self.assertRaises(OSError):
            monitor.read_suricata("no_such_log.json")


class AnalyzeAlertsTest(unittest.TestCase):
    def test_counts_per_source(self):
        alerts = pd.DataFrame([
            alert("40.80.148.42", "GPL WEB_SERVER 403 Forbidden"),
            alert("40.80.148.42",
                  "ET WEB_SERVER Possible CVE-2014-6271 Attempt"),
            alert("192.168.250.70", "GPL WEB_SERVER 403 Forbidden"),
        ])
        stats = monitor.analyze_alerts(alerts)
        self.assertEqual(list(stats.index),
                         ["40.80.148.42", "192.168.250.70"])
        self.assertEqual(list(stats.loc["40.80.148.42"]),
                         [2, 1, 2, False])
        self.assertEqual(list(stats.loc["192.168.250.70"]),
                         [1, 1, 1, True])


class DnsTest(unittest.TestCase):
    def test_heavy_dns_rule(self):
        dns = pd.DataFrame(
            [dns_row("192.168.250.40", "query")] * 30
            + [dns_row("192.168.250.100", "query")] * 20
            + [dns_row("192.168.250.70", "query")] * 3)
        heavy = monitor.find_heavy_dns(dns, 20)
        self.assertEqual(list(heavy.index),
                         ["192.168.250.40", "192.168.250.100"])

    def test_nxdomain_answer_counted_once(self):
        dns = pd.DataFrame([
            dns_row("192.168.250.40", "answer", rcode="NXDOMAIN"),
            dns_row("192.168.250.40", "answer", rcode="NXDOMAIN"),
            dns_row("192.168.250.40", "answer", dns_id="2",
                    rcode="NXDOMAIN"),
            dns_row("192.168.250.40", "query", dns_id="3"),
        ])
        counts = monitor.count_nxdomain(dns)
        self.assertEqual(counts["192.168.250.40"], 2)


class RiskTest(unittest.TestCase):
    def setUp(self):
        self.settings = copy.deepcopy(monitor.DEFAULT_SETTINGS)

    def test_score_is_weighted_sum(self):
        self.assertEqual(monitor.risk_score(0.98, 1), 98)
        self.assertEqual(monitor.risk_score(1, 0.05), 81)
        self.assertEqual(monitor.risk_score(0.5, 1), 60)
        self.assertEqual(monitor.risk_score(0, 0.2), 4)

    def test_level_by_thresholds(self):
        cases = ((100, "critical"), (80, "critical"), (79, "high"),
                 (60, "high"), (59, "medium"), (30, "medium"),
                 (29, "low"), (0, "low"))
        for score, level in cases:
            with self.subTest(score=score):
                self.assertEqual(monitor.risk_level(score, self.settings),
                                 level)

    def test_source_evidence(self):
        attacker = pd.DataFrame([
            alert("40.80.148.42",
                  "ET WEB_SERVER Possible CVE-2014-6271 Attempt")] * 25)
        tor = pd.DataFrame([
            alert("85.93.16.47",
                  "ET TOR Known Tor Relay/Router (Not Exit) Node Traffic "
                  "group 582")] * 2)
        scanner = pd.DataFrame([
            alert("192.168.2.50", "ET SCAN Microsoft RDP CVE-2014-6271")]
            * 21)
        infected = pd.DataFrame([
            alert("192.168.250.100",
                  "ETPRO TROJAN Ransomware/Cerber Onion Domain Lookup")] * 4)
        cve_info = {"CVE-2014-6271": {"cvss": 9.8}}
        none = attacker.iloc[:0]
        vt = {"malicious": 46, "total": 92}
        self.assertAlmostEqual(monitor.source_evidence(
            attacker, cve_info, none, {"malicious": 1, "total": 92}, 20),
            0.98)
        self.assertEqual(monitor.source_evidence(
            attacker, {}, none, None, 20), 0.5)
        self.assertEqual(monitor.source_evidence(
            tor, {}, none, vt, 20), 0.5)
        self.assertEqual(monitor.source_evidence(
            tor, {}, none, None, 20), 0)
        self.assertEqual(monitor.source_evidence(
            scanner, cve_info, none, None, 20), 0)
        self.assertEqual(monitor.source_evidence(
            infected, cve_info, infected, None, 20), 1)


class SettingsTest(unittest.TestCase):
    def test_broken_config_gives_defaults(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "config.json")
            with open(path, "w", encoding="utf-8") as file:
                file.write("{не json")
            settings, problems = monitor.load_settings(path)
            self.assertEqual(settings, monitor.DEFAULT_SETTINGS)
            self.assertEqual(len(problems), 1)
            settings, problems = monitor.load_settings(
                os.path.join(folder, "no.json"))
            self.assertEqual(settings, monitor.DEFAULT_SETTINGS)
            self.assertEqual(len(problems), 1)
            with open(path, "w", encoding="utf-8") as file:
                file.write('{"dns_limit": 50, "alerts_limit": "много", '
                           '"unknown": 1}')
            settings, problems = monitor.load_settings(path)
        self.assertEqual(settings["dns_limit"], 50)
        self.assertEqual(settings["alerts_limit"], 20)
        self.assertNotIn("unknown", settings)
        self.assertEqual(len(problems), 2)


class ParseVirusTotalTest(unittest.TestCase):
    def test_verdicts_are_counted(self):
        data = {"data": {"attributes": {
            "last_analysis_stats": {"malicious": 2, "suspicious": 1,
                                    "undetected": 40, "harmless": 49,
                                    "timeout": 0},
            "as_owner": "Example Ltd", "country": "US",
            "last_analysis_date": 1796476432}}}
        info = monitor.parse_virustotal(data)
        self.assertEqual((info["malicious"], info["total"]), (2, 92))
        self.assertEqual(info["last_analysis"], "2026-12-05")
        self.assertEqual(info["owner"], "Example Ltd")


if __name__ == "__main__":
    unittest.main()
