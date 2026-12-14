"""Мониторинг и реагирование на угрозы по логу Suricata.

Запуск из папки репозитория:
    python monitor.py           сохраненные ответы API из data/
    python monitor.py --online  запросы к API, ключи в .env
    python monitor.py --help    все параметры
Тесты: python -m unittest -v test_monitor
"""
import argparse
import copy
import gzip
import json
import logging
import os
import sys
import time
import zlib

import matplotlib.pyplot as plt
import pandas as pd
import requests
from dotenv import load_dotenv

DATA_DIR = "data"
CONFIG_FILE = "config.json"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
VULNERS_URL = "https://vulners.com/api/v3/search/lucene"
VIRUSTOTAL_URL = "https://www.virustotal.com/api/v3/ip_addresses/"
TELEGRAM_URL = "https://api.telegram.org/bot"  # для блока Telegram в notify()
DEFAULT_SETTINGS = {
    "suricata_log": DATA_DIR + "/suricata_sample.json.gz",
    "results_dir": "results",
    "cvss_limit": 7.0,    # уязвимости с таким баллом и выше попадают в отчёт
    "alerts_limit": 20,   # столько алертов от одного адреса считаю атакой
    "dns_limit": 20,      # столько DNS-запросов с узла уже стоит проверить
    "risk_critical": 80,  # оценка риска, с которой уровень критический
    "risk_high": 60,      # с такой высокий
    "risk_medium": 30,    # с такой средний, ниже низкий
}
RISK_LEVELS = ("critical", "high", "medium", "low")
LEVEL_NAMES = {"critical": "критический", "high": "высокий",
               "medium": "средний", "low": "низкий"}
# в оценке риска доказательства весят 0.8, частота событий 0.2
EVIDENCE_WEIGHT = 0.8
FREQUENCY_WEIGHT = 0.2
# столько стоит внешний адрес с числом алертов не ниже порога и без других
# доказательств
ATTACK_PROOF = 0.5
VT_PAUSE = 16  # бесплатный ключ VirusTotal: 4 запроса в минуту
# сигнатуры с такими началами считаю признаком вредоноса
MALWARE_PREFIXES = ("ET TROJAN", "ETPRO TROJAN",
                    "ET MALWARE", "ETPRO MALWARE")


def describe_error(error):
    """Короткое описание ошибки, без адреса запроса: в нём бывает токен."""
    if isinstance(error, requests.exceptions.RequestException):
        text = type(error).__name__
        if error.response is not None:
            text += f", код ответа {error.response.status_code}"
            if error.response.status_code == 429:
                text += ", превышен лимит запросов"
        return text
    return f"{type(error).__name__}: {error}"


def save_json(path, data):
    with open(path, "w", encoding="utf-8") as file:
        json.dump(data, file, indent=2, ensure_ascii=False)


def load_json(path):
    with open(path, encoding="utf-8") as file:
        return json.load(file)


def load_settings(path):
    """Читает настройки из config.json, возвращает настройки и список проблем.

    Нет файла, повреждённый файл, значение не того типа или незнакомое
    имя: берётся стандартное значение, описание проблемы попадает в список.
    """
    settings = copy.deepcopy(DEFAULT_SETTINGS)
    problems = []
    try:
        loaded = load_json(path)
        if not isinstance(loaded, dict):
            raise ValueError("в файле нет словаря настроек")
    except (OSError, ValueError) as error:
        problems.append(f"Настройки не прочитаны из {path}, работают "
                        f"стандартные. Ошибка: {describe_error(error)}")
        return settings, problems
    for name, value in loaded.items():
        if name in settings and isinstance(value, type(settings[name])):
            settings[name] = value
        else:
            problems.append(
                f"Настройка {name} из {path} не распознана, остаётся "
                f"стандартная {settings.get(name)!r}")
    return settings, problems


def setup_logging(path):
    """Журнал работы в файл, предупреждения ещё и в консоль."""
    logger = logging.getLogger()
    logger.setLevel(logging.INFO)
    file_handler = logging.FileHandler(path, mode="w", encoding="utf-8")
    file_handler.setFormatter(logging.Formatter(
        "%(asctime)s %(levelname)s %(message)s"))
    console = logging.StreamHandler()
    console.setLevel(logging.WARNING)
    console.setFormatter(logging.Formatter("%(message)s"))
    logger.addHandler(file_handler)
    logger.addHandler(console)


def parse_args():
    """Параметры командной строки."""
    parser = argparse.ArgumentParser(
        description="Мониторинг и реагирование на угрозы по логу Suricata. "
                    "Настройки берутся из config.json.")
    parser.add_argument("--log", help="лог Suricata, eve.json или .gz")
    parser.add_argument("--cvss", type=float,
                        help="порог CVSS, уязвимости ниже не попадают "
                             "в отчёт")
    parser.add_argument("--alerts", type=int,
                        help="порог числа алертов от одного адреса")
    parser.add_argument("--dns", type=int,
                        help="порог числа DNS-запросов с узла")
    parser.add_argument("--format", choices=["json", "csv", "all"],
                        default="all", help="формат отчёта, по умолчанию all")
    parser.add_argument("--online", action="store_true",
                        help="живые запросы к API вместо сохранённых "
                             "ответов")
    return parser.parse_args()


def parse_event(line):
    """Одно событие Suricata из строки лога.

    Возвращает словарь события или None, если событие другого типа.
    ValueError, KeyError, TypeError или AttributeError означают, что строка
    повреждена или в событии нет нужных полей.
    """
    event = json.loads(line)
    if "result" in event:
        # выгрузка из Splunk: само событие лежит в поле _raw
        event = json.loads(event["result"]["_raw"])
    kind = event["event_type"]
    if kind == "alert":
        return {"kind": "alert", "timestamp": event["timestamp"],
                "src_ip": event["src_ip"], "dest_ip": event["dest_ip"],
                "signature": event["alert"]["signature"],
                "severity": event["alert"]["severity"]}
    if kind == "dns":
        return {"kind": "dns", "src_ip": event["src_ip"],
                "dest_ip": event["dest_ip"],
                "dns_type": event["dns"].get("type"),
                "rcode": event["dns"].get("rcode"),
                "dns_id": event["dns"].get("id"),
                "time": event["timestamp"]}
    return None


def read_suricata(path):
    """Читает лог Suricata, возвращает два списка: алерты и DNS-события.

    Повреждённые строки и события без нужных полей пропускаются, их число
    пишется в журнал. Оборванный .gz читается до места обрыва.
    """
    events = {"alert": [], "dns": []}
    skipped = 0
    if path.endswith(".gz"):
        file = gzip.open(path, "rt", encoding="utf-8", errors="replace")
    else:
        file = open(path, encoding="utf-8", errors="replace")
    with file:
        try:
            for line in file:
                if not line.strip():
                    continue
                try:
                    parsed = parse_event(line)
                except (ValueError, KeyError, TypeError, AttributeError):
                    skipped += 1
                    continue
                if parsed:
                    kind = parsed.pop("kind")
                    events[kind].append(parsed)
        except (EOFError, zlib.error) as error:
            logging.warning("Лог %s оборван, прочитано то, что есть: %s",
                            path, error)
    if skipped:
        logging.warning("В логе %s пропущено повреждённых строк и событий "
                        "без полей: %d", path, skipped)
    return events["alert"], events["dns"]


def is_internal(ip):
    """Внутренние адреса: 10.x.x.x и 192.168.x.x, других сетей в логе нет."""
    return ip.startswith("10.") or ip.startswith("192.168.")


def find_cve(signatures):
    """Собирает номера CVE, которые встречаются в тексте сигнатур."""
    cve_ids = []
    for signature in signatures:
        if "CVE-" not in signature:
            continue
        tail = signature[signature.index("CVE-"):].split()
        if not tail:
            continue
        cve_id = tail[0].strip("().,:/")
        if cve_id not in cve_ids:
            cve_ids.append(cve_id)
    return cve_ids


def plural(count, one, few, many):
    """Выбирает форму слова по числу: 1 алерт, 2 алерта, 5 алертов."""
    if count % 100 in (11, 12, 13, 14):
        return many
    if count % 10 == 1:
        return one
    if count % 10 in (2, 3, 4):
        return few
    return many


def count_word(count, one, few, many):
    return f"{count} {plural(count, one, few, many)}"


def alert_word(count):
    """Английское слово alert в нужной форме для поля details отчёта."""
    if count == 1:
        return "alert"
    return "alerts"


def parse_nvd(data):
    """Достаёт балл CVSS, дату публикации и описание из ответа NVD API."""
    cve = data["vulnerabilities"][0]["cve"]
    metrics = cve.get("metrics", {})
    score = 0
    # у одной уязвимости бывает по несколько оценок v2.0, v3.0 и v3.1,
    # беру самую свежую версию
    for name in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        group = metrics.get(name)
        if group:
            score = max([float(item["cvssData"]["baseScore"])
                         for item in group])
            break
    description = ""
    for text in cve["descriptions"]:
        if text["lang"] == "en":
            description = text["value"]
    return {"cvss": score, "published": cve["published"][:10],
            "description": description}


def cvss_scores(value):
    """Все баллы из поля с оценкой CVSS в ответе Vulners.

    В одном поле бывает несколько оценок, например v3.0 и v3.1, каждая
    лежит в своём словаре под ключом baseScore.
    """
    scores = []
    if isinstance(value, dict):
        for name, item in value.items():
            if name in ("baseScore", "score") and type(item) in (int, float):
                scores.append(item)
            else:
                scores.extend(cvss_scores(item))
    elif isinstance(value, list):
        for item in value:
            scores.extend(cvss_scores(item))
    return scores


def find_vulners_cve(data, cve_id):
    """Запись об уязвимости с нужным номером CVE в ответе Vulners.

    Поиск отдаёт ещё бюллетени производителей вроде Red Hat и Debian, в их
    id номер CVE тоже есть, поэтому сверяю поле id целиком.
    """
    for hit in data["data"]["search"]:
        if hit["_source"].get("id") == cve_id:
            return hit["_source"]
    return None


def parse_vulners(data, cve_id):
    """Достаёт балл CVSS, дату публикации и описание из ответа Vulners."""
    source = find_vulners_cve(data, cve_id)
    if source is None:
        raise ValueError("в базе Vulners нет")
    # баллы разложены по версиям CVSS, беру самую свежую из тех, что есть
    score = 0
    for name in ("cvss4", "cvss3", "cvss2"):
        scores = cvss_scores(source.get(name))
        if scores:
            score = max(scores)
            break
    if score == 0:
        # отдельные версии не заполнены, остаётся общее поле cvss
        scores = cvss_scores(source.get("cvss"))
        score = max(scores) if scores else 0
    return {"cvss": score, "published": source.get("published", "")[:10],
            "description": source.get("description", "")}


def load_saved_cve_info(cve_id):
    """Читает сохранённый ответ Vulners или NVD из папки data/."""
    vulners_file = DATA_DIR + "/vulners_" + cve_id + ".json"
    info = None
    if os.path.exists(vulners_file):
        info = parse_vulners(load_json(vulners_file), cve_id)
        info["source"] = "Vulners API (saved response)"
        if info["cvss"] == 0:
            info = None  # в ответе нет балла, беру NVD
    if info is None:
        nvd_file = DATA_DIR + "/nvd_" + cve_id + ".json"
        info = parse_nvd(load_json(nvd_file))
        info["source"] = "NVD API (saved response)"
    return info


def ask_vulners(cve_id, api_key):
    """Спрашивает Vulners по номеру CVE и сохраняет ответ в data/."""
    payload = {"query": "id:" + cve_id, "size": 5,
               "fields": ["id", "title", "published", "description",
                          "cvss", "cvss2", "cvss3", "cvss4"]}
    response = requests.post(VULNERS_URL, json=payload, timeout=30,
                             headers={"X-Api-Key": api_key})
    response.raise_for_status()
    data = response.json()
    body = data.get("data") if isinstance(data, dict) else None
    if not isinstance(data, dict) or data.get("result") != "OK":
        # Vulners сообщает о некоторых ошибках с кодом 200
        raise ValueError("ошибка API" if not isinstance(body, dict)
                         else str(body.get("error", "ошибка API")))
    info = parse_vulners(data, cve_id)
    # ответ без балла не сохраняю, чтобы не заменить им нормальный
    if info["cvss"] == 0:
        raise ValueError("в ответе нет балла CVSS")
    save_json(DATA_DIR + "/vulners_" + cve_id + ".json", data)
    info["source"] = "Vulners API"
    return info


def ask_nvd(cve_id):
    """Спрашивает NVD по номеру CVE и сохраняет ответ в data/."""
    time.sleep(6)  # без ключа NVD разрешает 5 запросов за 30 секунд
    response = requests.get(NVD_URL, params={"cveId": cve_id}, timeout=30)
    response.raise_for_status()
    data = response.json()
    info = parse_nvd(data)
    if info["cvss"] == 0:
        raise ValueError("в ответе нет балла CVSS")
    save_json(DATA_DIR + "/nvd_" + cve_id + ".json", data)
    info["source"] = "NVD API"
    return info


def get_cve_info(cve_id, online):
    """Возвращает балл CVSS, дату и описание уязвимости.

    Онлайн: сначала Vulners, если задан ключ, при ошибке NVD. Ответ
    сохраняется в data/. Офлайн: читается сохранённый ответ из data/.
    """
    if not online:
        return load_saved_cve_info(cve_id)
    api_key = os.getenv("VULNERS_API_KEY")
    if api_key:
        try:
            return ask_vulners(cve_id, api_key)
        except (requests.exceptions.RequestException, KeyError,
                IndexError, TypeError, ValueError) as error:
            logging.warning("Vulners не ответил по %s, спрашиваю NVD. "
                            "Ошибка: %s", cve_id, describe_error(error))
    try:
        return ask_nvd(cve_id)
    except (requests.exceptions.RequestException, KeyError, IndexError,
            TypeError, ValueError) as error:
        logging.warning("API недоступно по %s, беру сохранённый ответ. "
                        "Ошибка: %s", cve_id, describe_error(error))
        return load_saved_cve_info(cve_id)


def parse_virustotal(data):
    """Достаёт число вердиктов, владельца и страну из ответа VirusTotal."""
    attributes = data["data"]["attributes"]
    stats = attributes["last_analysis_stats"]
    analyzed = attributes.get("last_analysis_date")
    return {
        "malicious": int(stats.get("malicious", 0)),
        "total": int(sum(stats.values())),
        "owner": attributes.get("as_owner") or "",
        "country": attributes.get("country") or "",
        "last_analysis": time.strftime("%Y-%m-%d", time.gmtime(analyzed))
        if analyzed else "",
    }


def load_saved_vt_info(ip):
    """Читает сохранённый ответ VirusTotal из папки data/."""
    info = parse_virustotal(
        load_json(DATA_DIR + "/virustotal_" + ip + ".json"))
    info["source"] = "VirusTotal API (saved response)"
    return info


def ask_virustotal(ip, api_key):
    """Спрашивает VirusTotal по адресу и сохраняет ответ в data/."""
    time.sleep(VT_PAUSE)
    response = requests.get(VIRUSTOTAL_URL + ip, timeout=30,
                            headers={"x-apikey": api_key})
    response.raise_for_status()
    data = response.json()
    info = parse_virustotal(data)
    save_json(DATA_DIR + "/virustotal_" + ip + ".json", data)
    info["source"] = "VirusTotal API"
    return info


def get_vt_info(ip, online):
    """Возвращает данные VirusTotal по адресу или None, если их нет.

    Онлайн спрашивает VirusTotal, при ошибке берётся сохранённый ответ
    из data/. Офлайн читается только сохранённый ответ.
    """
    if online:
        api_key = os.getenv("VIRUSTOTAL_API_KEY")
        if api_key:
            try:
                return ask_virustotal(ip, api_key)
            except (requests.exceptions.RequestException, KeyError,
                    IndexError, TypeError, ValueError) as error:
                logging.warning("VirusTotal не ответил по адресу %s, беру "
                                "сохранённый ответ. Ошибка: %s", ip,
                                describe_error(error))
    try:
        return load_saved_vt_info(ip)
    except (OSError, KeyError, IndexError, TypeError, ValueError) as error:
        logging.warning("По адресу %s данных VirusTotal нет. Ошибка: %s",
                        ip, describe_error(error))
        return None


def notify(message, level, log_lines):
    """Пишет находку в журнал уведомлений.

    Критический и высокий уровень выводятся в консоль, средний и низкий
    только записываются в журнал.
    """
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    log_lines.append(f"{stamp}  {level}  {message}")
    if level not in ("critical", "high"):
        return
    print(message)
    # Отправка в Telegram выключена: вживую не проверялась. Чтобы включить,
    # задать переменные окружения TELEGRAM_BOT_TOKEN и TELEGRAM_CHAT_ID
    # и раскомментировать блок до конца функции.
    # if not os.getenv("TELEGRAM_BOT_TOKEN") or not os.getenv(
    #         "TELEGRAM_CHAT_ID"):
    #     return
    # try:
    #     response = requests.get(
    #         TELEGRAM_URL + os.getenv("TELEGRAM_BOT_TOKEN", "")
    #         + "/sendMessage",
    #         params={"chat_id": os.getenv("TELEGRAM_CHAT_ID", ""),
    #                 "text": message}, timeout=10)
    #     if not response.json().get("ok"):
    #         print("    Telegram: сообщение не отправлено")
    # except requests.exceptions.RequestException as error:
    #     # в тексте ошибки есть адрес запроса, а в нём токен, поэтому
    #     # ошибка описывается без адреса
    #     print("    Telegram: сообщение не отправлено. Ошибка: "
    #           f"{describe_error(error)}")


def top_signature(alerts, ip):
    """Самая частая сигнатура алертов от указанного источника."""
    from_ip = alerts[alerts["src_ip"] == ip]
    return from_ip["signature"].value_counts().index[0]


def top_targets(alerts, ip):
    """Целевые хосты для алертов от указанного источника, до трёх штук."""
    targets = alerts[alerts["src_ip"] == ip]["dest_ip"].value_counts()
    return ", ".join(targets.index[:3])


def analyze_alerts(alerts):
    """Считает по каждому источнику число алертов, целей и сигнатур."""
    attacker_stats = pd.DataFrame({
        "alerts": alerts.groupby("src_ip").size(),
        "targets": alerts.groupby("src_ip")["dest_ip"].nunique(),
        "signatures": alerts.groupby("src_ip")["signature"].nunique(),
    }).sort_values("alerts", ascending=False)
    attacker_stats["internal"] = attacker_stats.index.map(is_internal)
    return attacker_stats


def find_heavy_dns(dns, dns_limit):
    """Адреса, с которых ушло не меньше dns_limit DNS-запросов.

    Берутся адреса, у которых запросов не меньше 10% от числа запросов
    самого активного адреса.
    """
    queries = dns[dns["dns_type"] == "query"]
    dns_by_src = queries["src_ip"].value_counts()
    heavy_dns = dns_by_src
    if len(dns_by_src) > 0:
        heavy_dns = dns_by_src[(dns_by_src >= dns_limit)
                               & (dns_by_src * 10 >= dns_by_src.max())]
    return heavy_dns


def count_nxdomain(dns):
    """Число ответов NXDOMAIN по адресам, которые спрашивали DNS.

    В одном ответе DNS бывает по две записи, имя и запись SOA, с одним
    номером транзакции и временем, поэтому ответ считается один раз.
    """
    answers = dns[(dns["dns_type"] == "answer")
                  & (dns["rcode"] == "NXDOMAIN")]
    answers = answers.drop_duplicates(["dest_ip", "dns_id", "time"])
    return answers.groupby("dest_ip").size()


def signature_cvss(signatures, cve_info):
    """Самый высокий балл CVSS среди номеров CVE, которые есть в сигнатурах.

    По номеру CVE берётся балл из ответа API уязвимостей.
    """
    scores = [cve_info[cve_id]["cvss"] for cve_id in find_cve(signatures)
              if cve_id in cve_info]
    return max(scores) if scores else 0


def source_evidence(source_alerts, cve_info, malware, vt, alerts_limit):
    """Самое сильное доказательство опасности источника алертов, от 0 до 1.

    Для внешнего адреса берётся наибольшее из балла CVSS самой опасной
    уязвимости из его сигнатур, делённого на 10, доли вредоносных вердиктов
    VirusTotal, единицы при сигнатуре вредоноса и ATTACK_PROOF при числе
    алертов не ниже порога. Для внутреннего узла считается только сигнатура
    вредоноса: его алерты чаще относятся к сканерам и ответам серверов.
    """
    if len(malware):
        return 1
    if is_internal(source_alerts["src_ip"].iloc[0]):
        return 0
    proof = 0
    if len(source_alerts) >= alerts_limit:
        proof = ATTACK_PROOF
    proof = max(proof, signature_cvss(source_alerts["signature"],
                                      cve_info) / 10)
    if vt and vt["total"]:
        proof = max(proof, vt["malicious"] / vt["total"])
    return proof


def risk_score(evidence, frequency):
    """Оценка риска от 0 до 100: доказательства и частота событий."""
    return round(100 * (EVIDENCE_WEIGHT * evidence
                        + FREQUENCY_WEIGHT * frequency))


def risk_level(score, settings):
    """Уровень риска по оценке: critical, high, medium или low."""
    for name in ("critical", "high", "medium"):
        if score >= settings["risk_" + name]:
            return name
    return "low"


def add_finding(findings, log_lines, finding, message, score, level):
    """Дописывает в находку оценку и уровень и добавляет её в список.

    Сообщение находки попадает в журнал уведомлений, а для критического
    и высокого уровня ещё и в консоль.
    """
    finding["risk_score"] = score
    finding["risk_level"] = level
    findings.append(finding)
    notify(f"{message}. Оценка риска {score}, уровень {LEVEL_NAMES[level]}",
           level, log_lines)


def assess_sources(alerts, source_stats, cve_info, vt_info, settings,
                   log_lines):
    """Оценивает риск источников алертов, выбирает реакцию по уровню.

    Критический уровень у внешнего адреса это блоклист, у внутреннего
    узла уведомление. Возвращает находки и блоклист.
    """
    findings = []
    block_rows = []
    alerts_limit = settings["alerts_limit"]
    for ip, row in source_stats.iterrows():
        source_alerts = alerts[alerts["src_ip"] == ip]
        malware = source_alerts[
            source_alerts["signature"].str.startswith(MALWARE_PREFIXES)]
        proof = source_evidence(source_alerts, cve_info, malware,
                                vt_info.get(ip), alerts_limit)
        score = risk_score(proof, min(1, row["alerts"] / alerts_limit))
        level = risk_level(score, settings)
        targets = top_targets(alerts, ip)
        signature = top_signature(alerts, ip)
        count = count_word(row["alerts"], "алерт", "алерта", "алертов")
        count_en = f"{row['alerts']} {alert_word(row['alerts'])}"
        reason = f"{count} против {targets}"
        if len(malware):
            reason += f', сигнатура вредоноса "{top_signature(malware, ip)}"'
        elif not row["internal"] and row["alerts"] >= alerts_limit:
            reason += f", порог {alerts_limit} достигнут"
        if vt_info.get(ip):
            reason += (f", VirusTotal: вредоносных вердиктов "
                       f"{vt_info[ip]['malicious']} из "
                       f"{vt_info[ip]['total']}")
        if row["internal"]:
            who = "внутренний узел"
            finding = {"type": "internal_host", "value": ip,
                       "details": f"{count_en}, top signature: {signature}",
                       "action": "logged"}
        else:
            who = "внешний адрес"
            finding = {"type": "external_ip", "value": ip,
                       "details": f"{count_en} against {targets}, "
                                  f"top signature: {signature}",
                       "action": "logged"}
        if not row["internal"] and level == "critical":
            block_rows.append({"ip": ip, "alerts": row["alerts"],
                               "targets": targets,
                               "top_signature": signature,
                               "risk_score": score})
            finding["type"] = "blocked_ip"
            finding["action"] = "added to blocklist.csv (imitation)"
            message = (f"[БЛОКИРОВКА] {who} {ip}: {reason}. Адрес внесён "
                       f"в {settings['results_dir']}/blocklist.csv")
        elif level in ("critical", "high"):
            if row["internal"]:
                finding["action"] = "notify: check the host"
                message = (f"[ВНИМАНИЕ] {who} {ip}: {reason}. "
                           f"Нужно проверить узел")
            else:
                finding["action"] = "notify admins: check the address"
                message = f"[ВНИМАНИЕ] {who} {ip}: {reason}"
        else:
            message = f"[ЖУРНАЛ] {who} {ip}: {reason}"
        add_finding(findings, log_lines, finding, message, score, level)
    blocklist = pd.DataFrame(
        block_rows, columns=["ip", "alerts", "targets", "top_signature",
                             "risk_score"])
    return findings, blocklist


def assess_cves(alerts, cve_ids, cve_info, settings, log_lines):
    """Оценивает риск уязвимостей из сигнатур: балл CVSS и частота."""
    findings = []
    for cve_id in cve_ids:
        if (cve_id not in cve_info
                or cve_info[cve_id]["cvss"] < settings["cvss_limit"]):
            continue
        info = cve_info[cve_id]
        hits = alerts[alerts["signature"].str.contains(cve_id)]
        sources = ", ".join(hits["src_ip"].value_counts().index[:3])
        targets = ", ".join(hits["dest_ip"].value_counts().index[:3])
        count = count_word(len(hits), "срабатывание", "срабатывания",
                           "срабатываний")
        score = risk_score(info["cvss"] / 10,
                           min(1, len(hits) / settings["alerts_limit"]))
        level = risk_level(score, settings)
        finding = {"type": "critical_cve", "value": cve_id,
                   "details": f"CVSS {info['cvss']:.1f}, published "
                              f"{info['published']}, {len(hits)} "
                              f"{alert_word(len(hits))}",
                   "action": "logged"}
        message = (f"{cve_id}, CVSS {info['cvss']:.1f}: в логе {count}, "
                   f"от {sources} к {targets}")
        if level in ("critical", "high"):
            finding["action"] = "notify admins: check and install updates"
            message = (f"[УЯЗВИМОСТЬ] {message}. Нужно проверить и "
                       f"установить обновления на {targets}")
        else:
            message = f"[ЖУРНАЛ] уязвимость {message}"
        add_finding(findings, log_lines, finding, message, score, level)
    return findings


def assess_dns(heavy_dns, nxdomain, settings, log_lines):
    """Оценивает риск внутренних узлов с частыми DNS-запросами."""
    findings = []
    for ip, count in heavy_dns.items():
        if not is_internal(ip):
            continue
        nx_count = int(nxdomain.get(ip, 0))
        score = risk_score(0, min(1, count / settings["dns_limit"]))
        level = risk_level(score, settings)
        finding = {"type": "heavy_dns", "value": ip,
                   "details": f"{count} DNS queries, "
                              f"{nx_count} NXDOMAIN answers",
                   "action": "logged"}
        message = (f"частые DNS-запросы с {ip}: "
                   f"{count_word(count, 'запрос', 'запроса', 'запросов')}, "
                   f"ответов NXDOMAIN: {nx_count}")
        if level in ("critical", "high"):
            finding["action"] = "notify: check the host"
            message = f"[ВНИМАНИЕ] {message}. Нужно проверить узел"
        else:
            message = f"[ЖУРНАЛ] {message}"
        add_finding(findings, log_lines, finding, message, score, level)
    return findings


def respond(alerts, source_stats, heavy_dns, nxdomain, cve_ids, cve_info,
            vt_info, settings):
    """Оценивает риск каждой находки и выбирает реакцию по уровню.

    Возвращает находки, отсортированные по убыванию оценки риска, строки
    журнала уведомлений и блоклист.
    """
    print("Уведомления выводятся в консоль и пишутся в "
          + settings["results_dir"] + "/notifications.log")
    print("Находки среднего и низкого уровня только записываются в журнал")
    log_lines = []
    findings, blocklist = assess_sources(
        alerts, source_stats, cve_info, vt_info, settings, log_lines)
    findings += assess_cves(alerts, cve_ids, cve_info, settings, log_lines)
    findings += assess_dns(heavy_dns, nxdomain, settings, log_lines)
    findings.sort(key=lambda finding: -finding["risk_score"])
    return findings, log_lines, blocklist


def make_chart(source_stats, path):
    """Строит график: топ-5 источников по числу алертов, сохраняет в png."""
    top = source_stats.head(5).sort_values("alerts")
    plt.figure(figsize=(10, 6))
    top["alerts"].plot(kind="barh")
    if len(top) > 1:
        plt.title(f"Топ-{len(top)} источников алертов в логе Suricata")
    else:
        plt.title("Источник алертов в логе Suricata")
    plt.xlabel("Число алертов")
    # в метаданных png не остаётся названия и версии matplotlib
    plt.savefig(path, metadata={"Software": None})
    plt.close()


def make_risk_chart(findings, path):
    """Строит график: число находок по уровням риска, сохраняет в png."""
    levels = pd.Series(
        [finding["risk_level"] for finding in findings]).value_counts()
    counts = levels.reindex(RISK_LEVELS, fill_value=0)
    counts.index = [LEVEL_NAMES[level] for level in counts.index]
    plt.figure(figsize=(10, 6))
    counts.plot(kind="bar")
    plt.xticks(rotation=0)
    plt.title("Находки по уровням риска")
    plt.ylabel("Число находок")
    # в метаданных png не остаётся названия и версии matplotlib
    plt.savefig(path, metadata={"Software": None})
    plt.close()


def main():
    args = parse_args()
    settings, problems = load_settings(CONFIG_FILE)
    for name, value in (("suricata_log", args.log),
                        ("cvss_limit", args.cvss),
                        ("alerts_limit", args.alerts),
                        ("dns_limit", args.dns)):
        if value is not None:
            settings[name] = value
    results_dir = settings["results_dir"]
    log_path = settings["suricata_log"]
    try:
        os.makedirs(results_dir, exist_ok=True)
        setup_logging(results_dir + "/monitor.log")
    except OSError as error:
        sys.exit("Папка результатов не создана: " + describe_error(error))
    # проблемы config.json пишутся в журнал, а не только в консоль
    for problem in problems:
        logging.warning(problem)
    load_dotenv()  # ключи API из файла .env, если он есть
    logging.info("Настройки: %s", settings)
    for name in ("alerts_limit", "dns_limit"):
        if settings[name] <= 0:
            sys.exit(f"Порог {name} должен быть больше нуля, "
                     f"а сейчас {settings[name]}")
    if args.online and not os.getenv("VIRUSTOTAL_API_KEY"):
        logging.warning("VIRUSTOTAL_API_KEY не задан, живых запросов "
                        "к VirusTotal не будет")

    # ---------- шаг 1: сбор данных ----------
    print("=== 1. Загрузка лога Suricata ===")
    print("Файл:", log_path)
    if not os.path.exists(log_path):
        logging.error("Файл лога не найден: %s", log_path)
        sys.exit(1)
    try:
        alert_rows, dns_rows = read_suricata(log_path)
    except OSError as error:
        logging.error("Лог %s не прочитан: %s", log_path,
                      describe_error(error))
        sys.exit(1)
    print(f"Алертов: {len(alert_rows)}, DNS-событий: {len(dns_rows)}")
    if not alert_rows and not dns_rows:
        logging.error("Лог %s не дал ни одного события", log_path)
        sys.exit(1)
    if not alert_rows:
        logging.info("В логе %s алертов нет", log_path)
        print("Алертов в логе нет, анализировать нечего.")
        return
    alerts = pd.DataFrame(alert_rows)
    dns = pd.DataFrame(dns_rows, columns=[
        "src_ip", "dest_ip", "dns_type", "rcode", "dns_id", "time"])
    print(f"Период: {alerts['timestamp'].min()} .. "
          f"{alerts['timestamp'].max()}")
    logging.info("Лог %s: алертов %d, DNS-событий %d", log_path,
                 len(alerts), len(dns))

    cve_ids = find_cve(alerts["signature"].unique())
    if cve_ids:
        print("Номера CVE в сигнатурах:", ", ".join(cve_ids))
    else:
        print("Номеров CVE в сигнатурах нет")
    cve_info = {}
    for cve_id in cve_ids:
        try:
            cve_info[cve_id] = get_cve_info(cve_id, args.online)
        except (OSError, KeyError, IndexError, TypeError,
                ValueError) as error:
            logging.warning("%s: данных из API нет. Ошибка: %s", cve_id,
                            describe_error(error))

    # ---------- шаг 2: анализ ----------
    print("\n=== 2. Анализ ===")
    source_stats = analyze_alerts(alerts)
    print("Источники алертов:")
    print(source_stats.to_string())

    print("\nВнешние адреса в VirusTotal:")
    vt_info = {}
    for ip in source_stats.index[~source_stats["internal"]]:
        info = get_vt_info(ip, args.online)
        if info:
            vt_info[ip] = info
            print(f"  {ip}: вредоносных вердиктов {info['malicious']} "
                  f"из {info['total']}, {info['owner']}, "
                  f"{info['country']}, {info['source']}")
        else:
            print(f"  {ip}: данных VirusTotal нет")

    print("\nУязвимости из API:")
    for cve_id in cve_ids:
        if cve_id in cve_info:
            info = cve_info[cve_id]
            print(f"  {cve_id}  CVSS {info['cvss']:.1f}  опубликована "
                  f"{info['published']}  {info['source']}")
        else:
            print(f"  {cve_id}  данных нет")

    heavy_dns = find_heavy_dns(dns, settings["dns_limit"])
    nxdomain = count_nxdomain(dns)
    print(f"\nСамые частые DNS-запросы, не меньше {settings['dns_limit']} "
          "запросов и не меньше 10% от самого активного адреса:")
    for ip, count in heavy_dns.items():
        word = count_word(count, "запрос", "запроса", "запросов")
        nx_count = int(nxdomain.get(ip, 0))
        print(f"  {ip:<15} {word}, ответов NXDOMAIN: {nx_count}")

    # ---------- шаг 3: реагирование ----------
    print("\n=== 3. Реагирование ===")
    findings, log_lines, blocklist = respond(
        alerts, source_stats, heavy_dns, nxdomain, cve_ids, cve_info,
        vt_info, settings)
    levels = {level: sum(1 for finding in findings
                         if finding["risk_level"] == level)
              for level in RISK_LEVELS}
    print("Уровни риска:", ", ".join(
        f"{LEVEL_NAMES[level]} {levels[level]}" for level in RISK_LEVELS))
    quiet = len(findings) - levels["critical"] - levels["high"]
    print("Записано в журнал без уведомления: "
          + count_word(quiet, "находка", "находки", "находок"))

    # ---------- шаг 4: отчёт и графики ----------
    print("\n=== 4. Отчёт и графики ===")
    report = {
        "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
        "suricata_log": log_path,
        "sources": ["Suricata log"] + sorted(
            {info["source"] for info in cve_info.values()}
            | {info["source"] for info in vt_info.values()}),
        "settings": settings,
        "events": {
            "alerts": int(len(alerts)),
            "dns": int(len(dns)),
            "first_alert": alerts["timestamp"].min(),
            "last_alert": alerts["timestamp"].max(),
        },
        "alerts_by_severity": {str(level): int(count) for level, count
                               in alerts["severity"].value_counts().items()},
        "top_sources": source_stats.head(5).to_dict("index"),
        "cve": cve_info,
        "virustotal": vt_info,
        "risk_levels": levels,
        "blocked_ips": blocklist["ip"].tolist(),
        "heavy_dns": {ip: int(count) for ip, count in heavy_dns.items()},
        "findings": findings,
    }
    saved = []
    if args.format in ("json", "all"):
        save_json(results_dir + "/report.json", report)
        saved.append("report.json")
    if args.format in ("csv", "all"):
        pd.DataFrame(findings, columns=[
            "type", "value", "details", "action", "risk_score",
            "risk_level"]).to_csv(results_dir + "/report.csv", index=False)
        saved.append("report.csv")
    with open(results_dir + "/notifications.log", "w",
              encoding="utf-8") as file:
        file.write("\n".join(log_lines) + "\n")
    blocklist.to_csv(results_dir + "/blocklist.csv", index=False)
    make_chart(source_stats, results_dir + "/report.png")
    make_risk_chart(findings, results_dir + "/risk_levels.png")
    saved += ["notifications.log", "blocklist.csv", "report.png",
              "risk_levels.png", "monitor.log"]
    print(f"Сохранено в {results_dir}: " + ", ".join(saved))
    print("Находок:", len(findings))
    logging.info("Готово: находок %d, уровни риска %s", len(findings),
                 levels)


if __name__ == "__main__":
    main()
