# rp × OWASP Juice Shop

[OWASP Juice Shop](https://owasp.org/www-project-juice-shop/) — специально
уязвимое приложение для обучения. Все команды ниже — **read-only** проверки
`send`/`diff`/`fuzz` и один вход в демо-аккаунт; они не меняют данные магазина.
Не используйте эти команды против чужих систем без разрешения.

## Быстрый старт на публичном демо

```bash
cd examples/juice-shop
./demo.sh
```

Скрипт по умолчанию работает с `https://demo.owasp-juice.shop`. Публичная демка
общая: она может отвечать `503` или ограничивать частоту запросов. Скрипт
делает всего несколько запросов с задержкой, но если демо недоступно — поднимите
свою копию (ниже).

## Своя копия (рекомендуется для auth/IDOR-тестов)

```bash
docker run --rm -p 3000:3000 bkimminich/juice-shop
# в другом терминале:
BASE=http://localhost:3000 AUTH=1 ./demo.sh
```

`AUTH=1` добавляет демонстрацию `--pre`/`--var`: логин → JWT в переменную →
`Authorization: Bearer {{token}}` → сравнение `whoami` анонимно и под админом.

## Команды по отдельности

Переменная для краткости:

```bash
BASE=https://demo.owasp-juice.shop
# или после docker run:
# BASE=http://localhost:3000
```

### 1. send: получить и красиво разобрать JSON

```bash
rp send "$BASE/rest/products/search?q=apple" --pretty --body-only
rp send "$BASE/rest/admin/application-version"
rp send "$BASE/rest/user/whoami"          # без токена: {"user":{}}
```

Сырой запрос из Burp тоже работает: скопируйте `GET /api/Products/1`, сохраните
в файл и выполните `rp send req.txt --body-only`. Для локального HTTP-стенда
добавьте `--scheme http`.

### 2. diff: сравнить два товара структурно

```bash
rp diff "$BASE/api/Products/1" "$BASE/api/Products/2" \
  --ignore-dynamic --max-lines 10
```

Вы увидите изменения `$.data.name`, `$.data.price`, `$.data.image` и т.п.
`--ignore-dynamic` убирает шум из `createdAt`/`updatedAt`.

Машиночитаемый вариант:

```bash
rp diff "$BASE/api/Products/1" "$BASE/api/Products/2" \
  --ignore-dynamic --json -
```

### 3. fuzz: найти аномалии в поиске

В Juice Shop поиск с несуществующим товаром возвращает короткий пустой JSON.
Поэтому baseline — заведомо пустой запрос, а payload'ы, меняющие поведение,
подсвечиваются:

```bash
rp fuzz "$BASE/rest/products/search?q=FUZZ" \
  -w payloads.txt --baseline zzz_nonexistent \
  --workers 2 --delay 0.2 --only-interesting
```

Ожидаемая картина: `apple` (нормальный результат), `%27%20OR%201%3D1--`
(сервер отвечает `500` — SQL-подобная ошибка видна по `status,len,sim`).
Payload `<script>alert(1)</script>` в этом API не отражается и совпадает с
baseline — это нормально, `reflect`-флаг эвристический.

Сохранить доказательства:

```bash
mkdir -p out
rp fuzz "$BASE/rest/products/search?q=FUZZ" -w payloads.txt \
  --baseline zzz_nonexistent --workers 2 --delay 0.2 \
  --save-dir out --save-requests
```

В `out/` появятся `.resp` и `.req` для флагнутых payload'ов; `.req` можно
переиграть через `rp send` или сравнить через `rp diff`.

### 4. --pre/--var: логин и авторизованный запрос

Команды для **локальной** копии (на публичной демке логин может быть
ограничен по частоте). Пароль по умолчанию в демо-стенде — `admin123`; если в
вашей версии он другой, поменяйте его в `local-login.req`.

```bash
# анонимный whoami
rp send local-whoami-anon.req --scheme http --body-only

# логин -> token -> авторизованный whoami
rp send local-whoami-auth.req --scheme http \
  --pre local-login.req \
  --var 'token="token"\s*:\s*"([^"]+)"' \
  --body-only --pretty

# diff: аноним vs админ (access control наглядно)
rp diff local-whoami-anon.req local-whoami-auth.req --scheme http \
  --pre local-login.req \
  --var 'token="token"\s*:\s*"([^"]+)"'
```

`--pre` отправляет `local-login.req`, `--var` вытаскивает JWT по regex (группа 1),
`{{token}}` подставляется в заголовок `Authorization` второго запроса.

## Полезные мелочи на этой демке

```bash
# скрыть успешные 200 и 404, оставить только прочие статусы (401/403/500/...)
rp fuzz "$BASE/api/Products/FUZZ" --range 1-20 \
  --filter-status 200,404 --only-interesting

# не отправлять ничего, посмотреть план
rp fuzz "$BASE/rest/products/search?q=FUZZ" -w payloads.txt --dry-run

# прогресс в stderr, JSON в stdout
rp fuzz "$BASE/rest/products/search?q=FUZZ" -w payloads.txt \
  --baseline zzz_nonexistent --progress --json - > results.json

# упасть с кодом 1, если что-то найдено (для CI)
rp fuzz "$BASE/rest/products/search?q=FUZZ" -w payloads.txt \
  --baseline zzz_nonexistent --fail-on-interesting
```

Публичная демка — общий стенд: не запускайте на ней большие словари, брутфорс
или разрушительные запросы. Для этого поднимите локальную копию.