# rp — raw HTTP repeater, semantic diff и anomaly-aware fuzzer

<p align="center">
  <img src="assets/banner.png" alt="rp — raw HTTP repeater, semantic diff, anomaly-aware fuzzer" width="100%">
</p>

[![CI](https://github.com/ShasReshu/rp-repeater/actions/workflows/ci.yml/badge.svg)](https://github.com/ShasReshu/rp-repeater/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-blue.svg)](pyproject.toml)
[![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen.svg)](pyproject.toml)
[![Version](https://img.shields.io/badge/version-1.2.0-informational.svg)](CHANGELOG.md)

[English](README.md) · **Русский**

`rp` закрывает самый частый цикл веб-пентеста тремя командами:

> **взять запрос → переиграть с изменением → понять, что реально изменилось.**

```bash
rp send   # переигровка raw-запроса (Burp / URL / stdin), через прокси, с override'ами
rp diff   # семантическое сравнение: JSON, HTML, текст, бинарь + машиночитаемый JSON
rp fuzz   # перебор payload'ов со сравнением с baseline и подсветкой аномалий
```

Один самодостаточный исполняемый файл на Python 3.8+ (только стандартная
библиотека; опционально `brotli`). **131 тест**, CI на Python 3.9–3.14.

> ⚠️ **Только для авторизованного тестирования.** Используйте `rp` против систем,
> на тестирование которых у вас есть разрешение (scope bug bounty, договор,
> учебные стенды вроде OWASP Juice Shop). Подробнее — [SECURITY.md](SECURITY.md).

<p align="center">
  <img src="assets/demo.png" alt="rp send / diff / fuzz" width="100%">
</p>

## Зачем это нужно

Burp Repeater + Comparer + Intruder — отличные инструменты, и именно в них веб-
тестер проводит большую часть дня. `rp` берёт этот цикл и делает его
скриптуемым, устойчивым к шуму и доступным везде, где есть Python:

| Боль | Что делает `rp` |
|---|---|
| Копировать запросы в Repeater снова и снова | `rp send req.txt -H ... -d ...` — raw-запросы Burp, URL или stdin |
| Два HTML выглядят по-разному, а изменился только CSRF-токен | HTML-режим сравнивает **видимый текст**; JSON — по путям; транспортные заголовки игнорируются |
| CSRF-токены / UUID / таймстампы заливают diff | `--ignore-dynamic`, `--ignore-key`, `--ignore-header` |
| Руками тащить токен/cookie из одного запроса в другой | `--pre login.req --var 'csrf=value="([^"]+)"' --pre-cookies` |
| 500 ID — непонятно, какой ответ интересный | `rp fuzz --range 1-500 --only-interesting`: флаги `status`/`len`/`sim`/`time`/`reflect` |
| Доказательства для отчёта | `--save-dir out --save-requests` → переигрываемый `.req` + raw `.resp`; `--json` / `--csv` |
| Обвязка для CI | `rp diff --json -` и `rp fuzz --fail-on-interesting` возвращают код 1 при находках |

<p align="center">
  <img src="assets/workflow.png" alt="Capture → replay → compare → prove" width="100%">
</p>

## Установка

```bash
# 1) отдельный файл
chmod +x rp
sudo install -m 755 rp /usr/local/bin/rp

# 2) pip / pipx (устанавливает команду rp)
pip install .
pipx install .

# 3) опционально: декодирование Content-Encoding: br
pip install '.[brotli]'
```

Проверка: `rp --version` → `rp 1.2.0`.

## Быстрый старт

```bash
./examples/demo.sh                    # локальное демо, внешняя сеть не нужна
cd examples/juice-shop && ./demo.sh   # сценарии для OWASP Juice Shop
```

### OWASP Juice Shop

В `examples/juice-shop/` лежат read-only сценарии `send` / `diff` / `fuzz` для
специально уязвимого Juice Shop. Публичная демка общая и может быть недоступна
или ограничивать частоту, поэтому надёжнее локальная копия:

```bash
docker run --rm -p 3000:3000 bkimminich/juice-shop
# в другом терминале:
cd examples/juice-shop
BASE=http://localhost:3000 AUTH=1 ./demo.sh
```

`AUTH=1` добавляет демонстрацию `--pre`/`--var`: логин → JWT → авторизованный
`whoami` → diff «аноним vs админ». Команды по отдельности —
в [`examples/juice-shop/README.md`](examples/juice-shop/README.md).

---

## `rp send` — переигровка запроса

Вход: raw HTTP-запрос (как из Burp _Copy request_), URL или `-` (stdin).
Поддерживаются HTTP/1.x, LF/CRLF, folded-заголовки, тело с пустыми строками и
текстовый дамп HTTP/2 с pseudo-заголовками (`:method:`, `:path:`, `:authority:`,
`:scheme:`).

```bash
rp send req.txt -H 'X-Forwarded-For: 127.0.0.1' -d 'user=admin'
rp send req.txt --path '/api/v2/users/1' -X DELETE --rm-header 'If-None-Match'
rp send https://target/api/me
cat req.txt | rp send - --pretty --meta
rp send req.txt -o resp.txt -q
rp send req.txt --proxy http://127.0.0.1:8080
rp send req.txt --proxy http://user:pass@127.0.0.1:8080
rp send https://target/api/me --verify
rp send https://target/api/me --cafile burp-ca.pem
rp send req.txt --connect-to 10.10.10.5
```

| Опция | Поведение |
|---|---|
| `-d/--data BODY` | заменяет тело; `GET` → `POST` без `-X`; добавляет `Content-Type: application/x-www-form-urlencoded`, если его не было; `Content-Length` пересчитывается |
| `-H/--header`, `--rm-header` | `-H` заменяет/добавляет заголовок; `-H 'Host: ...'` меняет и адрес назначения |
| `--host HOST[:PORT]` | меняет адрес назначения и `Host` |
| `--connect-to HOST[:PORT]` | меняет только адрес назначения, `Host` остаётся исходным |
| `--scheme http\|https` | для raw-запроса без абсолютного URL: `:80` в `Host` → `http`, `:443` → `https`, иначе `https` |
| `--proxy URL` | HTTP-прокси; HTTPS через CONNECT; Basic-авторизация из `user:pass@` |
| `--follow`, `--max-redirects N` | следование редиректам (выкл. по умолчанию); `Cookie` обновляется из `Set-Cookie` в пределах origin; при смене origin `Cookie`/`Authorization` сбрасываются; циклы и лимит отражаются в note |
| `--verify`, `--cafile FILE` | проверка TLS по системному хранилищу или своему CA (Burp/корпоративный CA); `--cafile` подразумевает проверку |
| `--timeout SEC`, `--retries N` | таймаут (15 с) и повторы при сетевых ошибках |
| `--pretty`, `--headers-only`, `--body-only`, `-q`, `-o FILE`, `--meta` | JSON pretty-print, выбор вывода, сохранение raw-ответа, статус/размер/время в stderr |
| `--color auto\|always\|never` | цвета; `NO_COLOR` учитывается в `auto` |

`gzip`/`deflate`/`br` декодируются прозрачно, chunked-ответы собираются. Без
`brotli` токен `br` вырезается из `Accept-Encoding`. `-o FILE` сохраняет уже
декодированный ответ с исправленными `Content-Length`/`Content-Encoding`.

---

## Переменные из pre-запроса (CSRF, логин, сессии)

Флаги `--pre`, `--var`, `--pre-cookies` работают во всех трёх командах.

```bash
rp send req.txt --scheme http --pre login.req \
  --var 'csrf=name="csrf" value="([^"]+)"' \
  --pre-cookies
```

- `NAME=REGEX`: берётся группа 1, если есть, иначе всё совпадение. Включены
  `re.S` и `re.M` (`^`/`$` работают построчно — удобно для
  `^Set-Cookie: sid=([^;]+)`).
- `{{NAME}}` подставляется в target, имена/значения заголовков и тело. Сетевой
  адрес назначения берётся из исходного `Host` / `--host` / `--connect-to`:
  `{{NAME}}` в `Host` меняет только заголовок.
- Pre-запрос самостоятелен: `--path`, `-d`, `-H`, `--method`, `--cookie` основного
  запроса на него не действуют. Сетевые опции (`--proxy`, `--timeout`, `--follow`,
  `--verify`, ...) и явный `--scheme` для raw-файла применяются.
- `--pre-cookies` собирает `Set-Cookie` со всех шагов редиректов при `--follow`
  и объединяет с существующим `Cookie` (значения из pre-ответа побеждают).
- В `rp diff` pre-запрос отправляется один раз, переменные применяются к обеим
  сторонам. В `rp fuzz` — один раз перед baseline; переменные и cookie
  подставляются после замены маркера, поэтому токен, содержащий `FUZZ`, не
  переписывается в каждом payload'е.
- `--dry-run` pre-запрос не отправляет (сети нет вообще).
- `--pre -` (stdin) нельзя комбинировать с другим вводом из stdin.

---

## `rp diff` — семантическое сравнение ответов

Каждая сторона — сохранённый ответ, raw-запрос (будет отправлен), URL или `-`.
Стороны можно смешивать; override'ы (`-H`, `-d`, `-X`, `--proxy`, `--pre`, ...)
применяются к обеим сторонам.

```bash
rp diff req_userA.txt req_userB.txt
rp diff https://target/api/user/1 https://target/api/user/2
rp diff resp1.txt resp2.txt --ignore-dynamic --ignore-key 'timestamp|nonce'
rp diff resp1.txt resp2.txt --json -
rp diff resp1.txt resp2.txt --json report.json
```

Что сравнивается:

* **Статус** — `200 OK -> 403 Forbidden`.
* **Заголовки** — по умолчанию игнорируются `Date`, `Content-Length`,
  `Content-Encoding`, `Transfer-Encoding` (`--all-headers` включает всё);
  дополнительные — `--ignore-header NAME`.
* **Тело** (`--mode auto|json|html|text`):
  * **JSON** — структурный diff по путям: `~ $.user.role: "user" -> "admin"`,
    `+ $.debug: {...}`, `- $.items[2]: 3`. Форматирование и порядок ключей не
    важны; `true` и `1` различаются, `1` и `1.0` — нет; UTF-8 BOM поддерживается.
  * **HTML** — по **видимому тексту** (скрипты, стили, скрытые input'ы и атрибуты
    не шумят). Если текст совпал, а разметка отличается — сообщается отдельно и
    показывается ограниченный raw-diff разметки.
  * **text** — unified diff с контекстом (`--context`).
  * **binary** — размеры, sha256, приблизительное сходство.
* **Шум**: `--ignore-dynamic` нормализует UUID, ISO-таймстампы, длинные
  hex/base64 (≥16/≥24 символов); `--ignore-key REGEX` исключает JSON-ключи; в
  HTML-режиме `--ignore-dynamic` нормализует и raw-разметку.
* **Лимиты**: `--max-lines N` (0 — без лимита), `--line-width N` (0 — без обрезки).

Машиночитаемый `rp diff --json -` содержит `different`, `a`/`b` (статус, длина,
заголовки, request), `status`, `headers.changes`, `body` (`mode`, `similarity`,
`changes` для JSON или `diff`/`meta` для HTML/text), `exit_code`. При
`--json -` человекочитаемый вывод подавляется; при `--json FILE` — остаётся.

---

## `rp fuzz` — перебор с автотриажем аномалий

В запросе (raw-файле или URL) должен быть маркер `FUZZ` (`--marker`). Он может
быть в пути, любом заголовке (включая `Host`) или теле. Перед перебором
отправляется **baseline** — тот же запрос с маркером, заменённым на
`--baseline VALUE` (по умолчанию пустая строка).

```bash
rp fuzz req.txt --range 1-5000 --workers 16 --only-interesting \
  --save-dir out/ --save-requests
rp fuzz req.txt -w examples/payloads.txt --proxy http://127.0.0.1:8080 \
  --filter-status 404 --fail-on-interesting
rp fuzz 'https://target/search?q=FUZZ' -p '<script>alert(1)</script>' -p 'test' \
  --json - --progress
rp fuzz req.txt --range 1-5 --dry-run
rp fuzz vhost_req.txt -w vhosts.txt --connect-to 10.10.10.5
rp fuzz req.txt -w payloads.txt --match-regex 'admin|debug' --filter-regex 'not found'
```

Источники payload'ов: `-w FILE` (по строке, пустые пропускаются, `-w -` — stdin),
`-p VALUE` (повторяемый), `--range A-B` (включительно, в любом направлении,
ведущие нули сохраняются; >1 000 000 значений отклоняется).

| Флаг | Условие |
|---|---|
| `status` | HTTP-статус отличается от baseline |
| `len` | `abs(Δ длины) > max(16 Б, --len-tolerance × длина baseline)` (по умолчанию 5%) |
| `sim` | сходство с baseline ниже `--sim-threshold` (0.85) |
| `time` | время ответа `> max(--slow-ms, 3 × baseline + 200 мс)` (пол по умолчанию 1000 мс) |
| `reflect:body` / `reflect:hdr` | payload (сырой/HTML/URL-encoded) появился в теле/заголовках и не встречался в baseline |
| `error` | запрос не выполнен или payload вызвал внутреннюю ошибку |

При поиске отражений игнорируются генерируемые заголовки (`Date`,
`Content-Length`, `Server`, `Connection`, `Keep-Alive`, `Transfer-Encoding`).
Сходство больших тел считается по выборке начало+середина+конец (до 20 000
символов) и не бывает ровно 100% для разных тел.

| Опция | Назначение |
|---|---|
| `--match-status LIST`, `--filter-status LIST` | оставить/скрыть статусы и диапазоны: `200,301-302,403` |
| `--match-regex REGEX`, `--filter-regex REGEX` | оставить/скрыть ответы по телу (`re.S`) |
| `--only-interesting` | только флагнутые строки в таблице (JSON/CSV не меняются) |
| `--fail-on-interesting` | код возврата 1, если есть хотя бы один флагнутый видимый payload |
| `--dry-run` | показать количество и первые 3 запроса без отправки; с `--json -`/`--csv -` — машиночитаемый план |
| `--progress` | прогресс в stderr (stdout чист для `--json -`) |
| `--save-dir DIR` | сохранять `.resp` для флагнутых payload'ов (`--save-all` — для всех) |
| `--save-requests` | рядом с `.resp` сохранять точный отправленный `.req` |
| `--json FILE`, `--csv FILE` | структурированный вывод; `-` — в stdout вместо таблицы |
| `--workers N` (1–256), `--delay SEC`, `--timeout SEC`, `--retries N`, `--follow` | сеть и производительность |
| `--payload-width N`, `--color` | оформление таблицы |

Фильтры применяются после отправки: выполняются все payload'ы, но в таблицу,
`--json`/`--csv` и `--save-dir` попадают только прошедшие фильтры (ошибки
статусными фильтрами не скрываются). В `summary`: `sent`, `total` (показано),
`filtered`, `interesting`, `errors`, `saved`, `flags`.

---

## Справка

Вся справка CLI на английском и покрывает все команды и опции:

```bash
rp --help          # обзор, примеры, pre-request переменные, коды возврата
rp send --help     # send: входы, override'ы, сеть/TLS, вывод, примеры
rp diff --help     # diff: режимы, шумовые фильтры, JSON, коды возврата
rp fuzz --help     # fuzz: источники, флаги, фильтры, доказательства, автоматизация
rp --version       # rp 1.2.0
```

## Burp Suite

1. Burp: _Copy request_ → сохранить в `req.txt`.
2. Поставить `FUZZ` туда, где должен быть payload (или использовать override'ы
   `rp send`/`rp diff`).
3. `rp fuzz req.txt -w ... --proxy http://127.0.0.1:8080` — HTTP идёт в
   absolute-form, HTTPS — через CONNECT-туннель.
4. Для HTTPS-цели raw-запрос по умолчанию идёт по TLS; для HTTP-цели добавьте
   `--scheme http` (или `Host: host:80` / абсолютный URL).
5. Для CA перехватывающего прокси: `--cafile burp-ca.pem`.

Типичные сценарии:

* **IDOR / доступ:** две сессии → `rp diff a b --json -`; перебор ID →
  `rp fuzz req.txt --range 1-1000 --save-dir out --save-requests`.
* **CSRF / логин:** `--pre login.req --var 'csrf=...' --pre-cookies`.
* **XSS / отражения:** `rp fuzz` со словарём → `reflect:body`/`reflect:hdr`.
* **Blind-инъекции / rate limit:** `--slow-ms 1500` и флаг `time`.
* **Доказательства:** `rp send ... -o before.txt`, изменение, `-o after.txt`,
  `rp diff before.txt after.txt --json report.json`.
* **CI/скрипты:** `rp diff` и `rp fuzz --fail-on-interesting` возвращают 1 при
  находках; `--json -` не смешивает данные с прогрессом и диагностикой.

## Коды возврата

| Код | Значение |
|---|---|
| `0` | успех; `diff` — ответы идентичны; `fuzz` — нет флагнутых payload'ов (или `--fail-on-interesting` не сработал); `--dry-run` завершён |
| `1` | `diff` нашёл различия; `fuzz --fail-on-interesting` нашёл аномалии; сетевая ошибка в `send`/`diff`/`fuzz` (включая pre-запрос или baseline) |
| `2` | ошибка использования, конфигурации или входных данных (нет маркера, неверный regex, `--var` без `--pre`, нет файла, ...) |

## Ограничения

* Одно TCP-соединение на запрос; `Transfer-Encoding: chunked` в теле запроса не
  собирается (chunked-ответы, в том числе в сохранённых файлах, декодируются).
* HTTP/2 по проводу не реализован (только импорт текстовых pseudo-заголовков).
* Нет общей cookie-jar между запусками: cookie обновляются при `--follow`
  (упрощённо, без учёта `Path`/`Domain`) и импортируются из `--pre` только с
  `--pre-cookies`.
* `--verify` по умолчанию выключен — осознанный выбор для стендов; для реальных
  целей используйте `--verify` или `--cafile`.
* `time` — эвристика; `--ignore-dynamic` может скрыть реальное изменение, похожее
  на длинный токен; `reflect` может давать ложные срабатывания на очень коротких
  payload'ах (1–3 символа).
* SOCKS-прокси не поддерживаются (только HTTP-прокси / CONNECT).
* Windows в CI не тестируется (CI на Ubuntu).

## Разработка и тесты

```bash
# все 131 тест: unit + локальные HTTP/HTTPS-серверы + прокси (обычный и CONNECT)
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest tests.test_rp -v

./examples/demo.sh
python3 -m py_compile rp tests/test_rp.py
```

CI: `.github/workflows/ci.yml` — матрица Python 3.9–3.14 (тесты + демо) и
отдельная сборка wheel/sdist с установкой в чистый venv.

## Ассеты

| Файл | Где использовать |
|---|---|
| `assets/banner.png` (`.svg`) | баннер в начале README |
| `assets/demo.png` (`.svg`) | демонстрация вывода в README / статьях |
| `assets/workflow.png` (`.svg`) | схема capture → replay → compare → prove |
| `assets/social-preview.png` (`.svg`) | GitHub **Settings → Social preview** (1280×640) |
| `assets/logo.png` (`.svg`) | аватар репозитория / логотип (512×512) |

## Структура репозитория

```
.
├── rp                      # инструмент: один исполняемый файл, только stdlib
├── README.md               # английский README
├── README.ru.md            # этот файл
├── CHANGELOG.md
├── CONTRIBUTING.md
├── SECURITY.md
├── LICENSE                 # MIT
├── pyproject.toml          # pip/pipx install ., extras: brotli
├── Makefile                # make test | demo | install | check
├── assets/                 # banner, demo, workflow, social-preview, logo (SVG + PNG)
├── examples/
│   ├── demo.sh             # самодостаточное локальное демо
│   ├── payloads.txt        # компактный словарь payload'ов
│   └── juice-shop/         # готовые сценарии для OWASP Juice Shop
├── tests/
│   └── test_rp.py          # 131 тест (unit + интеграционные)
└── .github/
    ├── workflows/ci.yml
    └── ISSUE_TEMPLATE/
```

## Авторизованное использование и лицензия

`rp` — инструмент тестирования безопасности. Используйте его **только** против
систем, которыми вы владеете или на тестирование которых у вас есть письменное
разрешение. Ответственность за соблюдение закона и scope цели лежит на вас.
См. [SECURITY.md](SECURITY.md).

MIT — см. [LICENSE](LICENSE). Copyright (c) 2026 ShasReshu.
