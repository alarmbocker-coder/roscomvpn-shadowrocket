# Аудит и принятые решения — 6 декабря 2026

## Репозиторий и история

Проверен `main` на `48be8c5` (5 декабря), история генератора/workflow и все существующие списки. История пользовательских изменений: `e9a0c5c` — Apple DIRECT, `4109dbb` — ГПН, `6f8bf83` — InAppStory; TikTok вынесен в custom в `e91155c`. Эти файлы сохранены без редактирования. Старые ежедневные коммиты меняли временные метки даже при одинаковом содержимом. Генератор имел неправильный fallback owner `forg-lib-lov`, README ссылался на него. Теперь URL указывает на владельца этого репозитория.

Существующий workflow имел ежедневный cron и ручной запуск. При HTTP-ошибках генератор пропускал списки и продолжал публикацию; в одном обновлении могли оказаться старые и новые данные, а список мог отсутствовать. Regex молча отбрасывались, рекурсивные includes не имели защиты цикла, CIDR проверялись только регулярным выражением, зависимости pip не закреплялись. Теперь единственный обязательный внешний список проверяется целиком; неподдерживаемый формат останавливает обновление. Сохранены минимальные стандартные правила, нет рекурсивных downloads и runtime RULE-SET.

## RoscomVPN

Проверены первоисточники:

- [Routing README](https://github.com/hydraponique/roscomvpn-routing): оригинал предназначен для Happ/INCY/Mihomo и таргетирует RU **и BY**.
- [DEFAULT.JSON](https://raw.githubusercontent.com/hydraponique/roscomvpn-routing/main/HAPP/DEFAULT.JSON): Domestic DNS 77.88.8.8 и Remote DNS 8.8.8.8, но также отдельные игровые/Apple/Microsoft DIRECT и порядок block-proxy-direct. Это не строгая политика из текущего запроса.
- [GeoSite data](https://github.com/hydraponique/roscomvpn-geosite/tree/master/data), [category-ru](https://github.com/hydraponique/roscomvpn-geosite/blob/master/data/category-ru), [GeoIP](https://github.com/hydraponique/roscomvpn-geoip). Ссылки релизов в DEFAULT указывали на версии 202612050717 (geosite), 202612051150 (geoip). Двоичные Xray dat не являются Shadowrocket MMDB.
- [Дополнительный мобильный whitelist](https://github.com/hxehex/russia-mobile-internet-whitelist): проверен текущий текст и исторический сгенерированный файл; не используется как обязательный источник. При уже имеющихся `.ru` и выбранных российских доменах добавляет много повторных хостов; доступность в мобильном whitelist не равна принадлежности домена России.

Исторические списки: `direct-ips` — 36703 CIDR, `whitelist-ips` — 6710, `private-ips` — 27; `whitelist-domains` — 467 и `hxehex-whitelist` — 909 правил. Игры, Apple/Microsoft, Twitch/Pinterest и torrent напрямую нарушали запрос. `whitelist-domains` содержит IP-checkers, Windsurf и международные домены. Подключать весь список только по названию небезопасно для выбранной политики. Списки REJECT (включая 10937 ads-reject) не относятся к разделению Россия/остальное. Они сохранены как история, но не используются.

`category-ru` также содержит глобальные IP-checkers и международные банки. Глобальные домены UBS/Mizuho и общая платформа Tilda исключены. Российские домены/поддомены и остальная поддерживаемая часть списка конвертируются в DOMAIN/DOMAIN-SUFFIX. Сохраняется источник и SHA-256; конкретный проверенный commit URL — в [sources/lock.json](../sources/lock.json).

## Shadowrocket: степень подтверждения

Официальные источники — [сайт разработчика](https://shadowlaunch.com/) (ссылка из App Store) и [App Store, описание и Version History](https://apps.apple.com/us/app/shadowrocket/id932747118). Они подтверждают импорт URL, domain/suffix/CIDR/GeoIP, IPv6 и encrypted DNS. В истории 2.2.93 указана отдельная DNS-маршрутизация DIRECT-доменов и исправления обновления remote rule sets. Точного полного официального текстового справочника `.conf` на сайте разработчика не найдено. Сайты с названиями «Shadowrocket Official Manual» из поисковой выдачи не приняты за официальную документацию.

Для точного текстового синтаксиса дополнительно проверены **сообщественные**, не официальные источники:

- [dler-io Complete.conf](https://github.com/dler-io/Rules/blob/main/Shadowrocket/Complete.conf): `dns-direct-system`, `dns-direct-fallback-proxy`, `ipv6`, `IP-CIDR6`, `GEOIP`, `FINAL`.
- [haritos90 reference](https://github.com/haritos90/shadowrocket-config-files): `#proxy`, `proxy-dns-server`, `dns-fallback-system`, новый `direct-dns-server`, локальный DNS и приоритет правил. Это описание автора конфигурации, не контракт разработчика.

Используется давно применяемый `dns-direct-system = true`, а не неподтверждённое перенесение DNS Xray в формат Shadowrocket. Общий DNS имеет `#proxy`, fallback тоже; имя прокси bootstrap'ится системно. Доменные DIRECT выше GEOIP и FINAL; у GEOIP нет no-resolve, локальные CIDR с no-resolve. Список из двух DNS в одной строке не создаёт split DNS — прежнее объяснение удалено. Современный `direct-dns-server` не включён, поскольку для локальных ресурсов нужен DNS текущей сети, и дополнительная опция не нужна.

Включён IPv6, нет глобальных IPv6 исключений из туннеля, unsupported UDP не переходит DIRECT. Процессные правила и обход по торрент-портам не добавлены: нет достаточного официального подтверждения переносимой process-based маршрутизации между iOS/macOS. Нет гарантий обхода всех ограничений сети, всех протоколов или отсутствия утечек; на устройствах ещё требуется импорт, проверка логов DNS, IPv6, UDP и отказа прокси. Python-модель приоритетов не подменяет движок Shadowrocket.

Workflow закрепляет официальный [actions/checkout v7.0.1](https://github.com/actions/checkout/releases/tag/v7.0.1) по SHA, проверенному через git ls-remote; небезопасные PR-режимы не разрешаются.
