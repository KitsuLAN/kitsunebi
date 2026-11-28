# Kitsunebi

Kitsunebi (狐火, «лисьи огни») — хранилище и раздача файлов для [KitsuLAN](https://github.com/KitsuLAN/KitsuLAN)
и игрового контента, который в нём обсуждают: модов, сборок и клиентов. Узел хранит файлы по
содержимому кусками, отдаёт их по паспортам ядра KitsuLAN и — в следующих шагах — раздаёт роем вместе
с узлами участников и торрентом.

Пишется заново вместо прототипа Ambershard; разбор и решения — в репозитории KitsuLAN
(`docs/REVIEW_ambershard.md`, `docs/contracts/kitsunebi_passport.md`, Р196–Р209).

## Устройство

- **Elixir/OTP и Rust через NIF.** Сеть, паспорта, метаданные, сборщик и HTTP — на BEAM; BLAKE3 и
  нарезка FastCDC — на Rust (`native/kitsunebi_nif`).
- **Куски.** FastCDC от 16 до 256 КиБ, в среднем 64 КиБ; кусок с BLAKE3 хранится один раз на
  неймспейс. Файл — манифест кусков, его адрес — BLAKE3 всего содержимого.
- **Шарды** до 128 МБ, начало куска выровнено по 4 КиБ; порядок записи — куски, `fsync`, транзакция
  индекса (SQLite). Сборщик убирает файлы без ссылок, компакция переписывает шарды, где живого мало.
- **Картинки** (libvips через Vix): размеры, заглушка ThumbHash и уменьшенная копия WebP до 800×800
  — отдельным файлом; ссылки на копию идут вместе с оригиналом. Отдача по подсказке размера
  (`?width=&height=`) сама выбирает копию, если та покрывает рамку.

## Запуск

```sh
docker build -t kitsunebi .
docker run -p 4200:4200 -v kitsunebi:/data \
  -e KITSUNEBI_TRUSTED_ISSUERS=kitsulan:<hex открытого ключа инстанса> \
  -e KITSUNEBI_CORS_ORIGINS=https://chat.example \
  kitsunebi
```

Подписантов можно брать и из файла (`KITSUNEBI_TRUSTED_ISSUERS_FILE`, по строке на подписанта): так
его заполняет ядро KitsuLAN в Compose. Порт — `KITSUNEBI_PORT` (4200), данные — `KITSUNEBI_DATA_DIR`.

## Разработка

```sh
mix deps.get
mix test
```

Нужны Elixir 1.20 и Rust (cargo в `PATH`).

## Лицензия

AGPL-3.0-or-later. Часть идей и кода взята из прототипа Ambershard того же автора.
