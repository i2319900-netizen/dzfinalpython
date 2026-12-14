# Итоговое ДЗ. Автоматизированный мониторинг и реагирование на угрозы

Скрипт `monitor.py` читает лог Suricata, достает из текста сигнатур номера
CVE и спрашивает по ним балл CVSS в API уязвимостей, основной источник
Vulners, запасной NVD. Внешние адреса из лога проверяются в VirusTotal. Для
каждой находки считается оценка риска от 0 до 100 и по ней уровень: низкий,
средний, высокий или критический. По уровню выбирается реакция: блоклист,
уведомление в консоль или запись в журнал. Блоклист сохраняется в
`results/blocklist.csv`, уведомления в `results/notifications.log`, отчет в
`results/report.json` и `results/report.csv`, графики в `results/report.png`
и `results/risk_levels.png`, журнал работы в `results/monitor.log`.

Запуск из папки репозитория: `pip install -r requirements.txt`, затем
`python monitor.py`. Ключи `VULNERS_API_KEY` и `VIRUSTOTAL_API_KEY`
вписываются в файл `.env`, образец файла в `.env.example`. Пути и пороги
лежат в `config.json`. С параметром `--online` скрипт отправляет запросы
в Vulners, NVD и VirusTotal, без него читает сохраненные ответы из папки
`data`. Другой лог задается параметром `--log`, пороги параметрами
`--cvss`, `--alerts` и `--dns`, формат отчета параметром `--format json`
или `csv`.

Скрипт проверен на образце `data/suricata_sample.json.gz` и полном логе
https://s3.amazonaws.com/botsdataset/botsv1/json-by-sourcetype/botsv1.suricata.json.gz
из набора botsv1, результаты по нему в `results_full_log`.

## Пример работы

Вывод `python monitor.py` без параметров:

```
=== 1. Загрузка лога Suricata ===
Файл: data/suricata_sample.json.gz
Алертов: 623, DNS-событий: 7309
Период: 2016-08-10T15:36:48.130747-0600 .. 2016-08-10T16:21:51.814415-0600
Номера CVE в сигнатурах: CVE-2014-6271, CVE-2012-3152, CVE-2015-1635

=== 2. Анализ ===
Источники алертов:
                alerts  targets  signatures  internal
src_ip
40.80.148.42       538        1          50     False
192.168.250.70      51        1           1      True
192.168.250.20      34        1           1      True

Внешние адреса в VirusTotal:
  40.80.148.42: вредоносных вердиктов 1 из 92, Microsoft Corporation, US, VirusTotal API (saved response)

Уязвимости из API:
  CVE-2014-6271  CVSS 9.8  опубликована 2014-09-24  Vulners API (saved response)
  CVE-2012-3152  CVSS 9.1  опубликована 2012-10-16  Vulners API (saved response)
  CVE-2015-1635  CVSS 9.8  опубликована 2015-04-14  Vulners API (saved response)

Самые частые DNS-запросы, не меньше 20 запросов и не меньше 10% от самого активного адреса:
  192.168.250.20  234 запроса, ответов NXDOMAIN: 49
  192.168.250.100 232 запроса, ответов NXDOMAIN: 57
  192.168.250.40  115 запросов, ответов NXDOMAIN: 113

=== 3. Реагирование ===
Уведомления выводятся в консоль и пишутся в results/notifications.log
Находки среднего и низкого уровня только записываются в журнал
[БЛОКИРОВКА] внешний адрес 40.80.148.42: 538 алертов против 192.168.250.70, порог 20 достигнут, VirusTotal: вредоносных вердиктов 1 из 92. Адрес внесён в results/blocklist.csv. Оценка риска 98, уровень критический
[УЯЗВИМОСТЬ] CVE-2014-6271, CVSS 9.8: в логе 36 срабатываний, от 40.80.148.42 к 192.168.250.70. Нужно проверить и установить обновления на 192.168.250.70. Оценка риска 98, уровень критический
[УЯЗВИМОСТЬ] CVE-2012-3152, CVSS 9.1: в логе 1 срабатывание, от 40.80.148.42 к 192.168.250.70. Нужно проверить и установить обновления на 192.168.250.70. Оценка риска 74, уровень высокий
[УЯЗВИМОСТЬ] CVE-2015-1635, CVSS 9.8: в логе 1 срабатывание, от 40.80.148.42 к 192.168.250.70. Нужно проверить и установить обновления на 192.168.250.70. Оценка риска 79, уровень высокий
Уровни риска: критический 2, высокий 2, средний 0, низкий 5
Записано в журнал без уведомления: 5 находок

=== 4. Отчёт и графики ===
Сохранено в results: report.json, report.csv, notifications.log, blocklist.csv, report.png, risk_levels.png, monitor.log
Находок: 9
```

## Задание повышенной сложности

Сделаны оба блока, А и Б.

Блок А. Данные из разных источников сопоставлены по общему признаку, по
адресу источника алертов и по номеру CVE. Внешний адрес из лога Suricata
проверяется в VirusTotal, номера CVE из сигнатур этого же адреса в Vulners
или NVD. Для каждой находки считается оценка риска по двум факторам,
доказательствам и частоте событий:

```
оценка = 100 * (0.8 * доказательства + 0.2 * частота)
```

Доказательства для внешнего адреса это наибольшее из значений: балл CVSS
самой опасной CVE из его сигнатур, деленный на 10, доля вредоносных
вердиктов VirusTotal и 0.5, если алертов от адреса не меньше порога
`alerts_limit`. Сигнатура вредоноса дает доказательства 1. Для внутреннего
узла доказательства равны 1 при сигнатуре вредоноса и 0 в остальном. Для
уязвимости доказательства это балл CVSS, деленный на 10, для частых
DNS-запросов 0. Частота это число событий, деленное на порог, но не больше
1: числа алертов источника и числа срабатываний CVE к `alerts_limit`, числа
DNS-запросов к `dns_limit`. Уровень определяется по оценке: критический от
80, высокий от 60, средний от 30, ниже низкий. Реагирование зависит от
уровня. Критический у внешнего адреса вносит адрес в
`results/blocklist.csv` и выводит уведомление, критический и высокий у
внутреннего узла и уязвимости выводят уведомление, средний и низкий только
записываются в `results/notifications.log`. Оценка и уровень записываются
для каждой находки в `results/report.json` и `results/report.csv`, график
числа находок по уровням сохраняется в `results/risk_levels.png`.

Блок Б. Ключи API лежат в файле `.env`, в репозитории только образец
`.env.example`. Параметры командной строки разбираются через `argparse` и
перекрывают настройки из `config.json`. Ошибки обрабатываются без аварийного
завершения: при недоступности API, таймауте и коде 429 берется сохраненный
ответ, при повреждении лога пропускаются битые строки, при отсутствии лога
или событий в нем скрипт сообщает об ошибке и выходит с кодом 1. События
работы пишутся в журнал `results/monitor.log` через `logging`. Для функций
анализа написаны автотесты на `unittest`, их 13, все проходят.

Команды запуска из папки репозитория:

```
python monitor.py
python monitor.py --online
python monitor.py --log other.json --cvss 8.0 --alerts 50 --dns 100
python monitor.py --format json
python -m unittest -v test_monitor
```

Запуск с отсутствующим логом, `python monitor.py --log missing.json`,
завершается с кодом 1:

```
=== 1. Загрузка лога Suricata ===
Файл: missing.json
Файл лога не найден: missing.json
```

Вывод `python -m unittest -v test_monitor`:

```
test_counts_per_source (test_monitor.AnalyzeAlertsTest) ... ok
test_heavy_dns_rule (test_monitor.DnsTest) ... ok
test_nxdomain_answer_counted_once (test_monitor.DnsTest) ... ok
test_numbers_from_signatures (test_monitor.FindCveTest) ... ok
test_verdicts_are_counted (test_monitor.ParseVirusTotalTest) ... ok
test_broken_lines_are_skipped (test_monitor.ReadSuricataTest) ... ok
test_gz_log (test_monitor.ReadSuricataTest) ... ok
test_missing_file (test_monitor.ReadSuricataTest) ... ok
test_splunk_export (test_monitor.ReadSuricataTest) ... ok
test_level_by_thresholds (test_monitor.RiskTest) ... ok
test_score_is_weighted_sum (test_monitor.RiskTest) ... ok
test_source_evidence (test_monitor.RiskTest) ... ok
test_broken_config_gives_defaults (test_monitor.SettingsTest) ... ok

----------------------------------------------------------------------
Ran 13 tests in 0.010s

OK
```
