# awg3.1-mikrotik-native

Экспериментальный клиент AmneziaWG 3.1 на C для контейнера MikroTik RouterOS.
Клиент сам обрабатывает туннель; WireGuard в RouterOS для него не нужен.
Проверка на оборудовании проводилась на RB4011 (ARMv7) и RB5009 (ARM64)
с RouterOS 7.25.1. Это не заявление о полной совместимости, безопасности
или производительности.

## Установка

Нужны RouterOS 7, архитектура `arm` или `arm64`, пакет `container` и разрешения
`container`, `fetch`, `scheduler` в `device-mode`. Сохраните резервную копию
роутера в защищённом месте. В терминале MikroTik:

```routeros
/tool/fetch url="https://kallyanbl4.github.io/awg3.1-mikrotik-native/install.rsc" dst-path="install.rsc" check-certificate=yes
/import install.rsc
```

Это загрузка и запуск кода из сети с правами администратора. До импорта можно
прочитать [установщик](docs/install.rsc) и [менеджер](docs/awg.rsc).
[Форма настройки](https://kallyanbl4.github.io/awg3.1-mikrotik-native/)
обрабатывает конфиг в браузере и показывает команды для подключения.
Она принимает `.conf` или ссылку `vpn://` только для подключения; вместо
ссылки менеджеру можно передать строку `awg1:` из формы.

```routeros
$awg peer "vpn://..."
$awg route list vpn_addresses
```

`vpn://...` — место для вашей ссылки, а `vpn_addresses` — имя существующего
непустого списка IPv4-адресов RouterOS. Выполняйте следующую команду после
успешного завершения предыдущей. Первый `$awg peer` оставляет маршрутизацию
выключенной: режим выбирается отдельно.

| Команда | Действие |
|---|---|
| `$awg config lan=bridge subnet=192.168.88.0/24 disk=usb1` | Настройки до создания контейнера; по умолчанию LAN — `bridge`, диск — `disk1`. |
| `$awg peer "awg1:..."` | Проверить и применить один профиль. |
| `$awg route list vpn_addresses` | Направлять новые IPv4-соединения к адресам списка в туннель. |
| `$awg route all` | Направлять новые IPv4-соединения в интернет из выбранной LAN в туннель. |
| `$awg route off` | Удалить правила переключения, сохранив контейнер. |
| `$awg restart` | Перезапустить контейнер. |
| `$awg stats` | Показать состояние и счётчики. |
| `$awg update` | Загрузить и проверить обновление, затем заменить контейнер. |
| `$awg remove` | Удалить объекты менеджера. |
| `$awg` | Справка. |

Форматы конфигурации, параметры клиента и маршрутизация описаны в
[документации](docs/configuration.md).

## Ограничения

- Менеджер `$awg` рассчитан на один peer и числовой IPv4 `Endpoint` с одним портом.
  Сам клиент `awg-native-c` при прямом запуске контейнера также поддерживает
  IPv4 DNS-имена и диапазон портов сервера `lo-hi` в `Endpoint`, ротацию порта
  (`--port-rotate-interval`, `--port-rotate-mb`, `--port-rotate-soft`) и цепочку
  резервных профилей обфускации (`--fallback-config`, `--fallback-after`); IPv6-endpoint
  отклоняется.
- Менеджеру нужен один IPv4 `Address` (префикс не важен, на роутере он назначается как
  `/32`) и `AllowedIPs`, включающий `0.0.0.0/0`.
  IPv6 через туннель команды `$awg` не направляют; DNS роутера не настраивают.
- Строка с приватным ключом хранится в окружении контейнера RouterOS и видна
  в обычном `/export` и `/container/print detail`. Перед публикацией выгрузки
  вырежьте строку конфигурации. Сжатие и base64url не защищают ключ от чтения.
- Ссылки `vpn://` с доступом к управлению сервером отклоняются. Разбор
  проверен на синтетических примерах; настоящие ссылки `vpn://` не проверены.
- Передача трафика устройства из домашней сети через правила `$awg` пока
  не проверена. Успех `--check-connect` подтверждает аутентифицированное
  рукопожатие с сервером; передачу данных и маршрутизацию проверяют отдельно.
- Включённый менеджером `--udp-connect` требует перезапуска клиента при смене
  адреса сервера.

## Сборка и тесты

Сборка рассчитана на POSIX-хост: нужны Python 3.12+, Zig 0.16.0, Git, make
и Perl в `PATH`. Запуск C-тестов поддерживает Linux на amd64, ARM64 или
ARMv7. Сборщик скачивает закреплённые зависимости из `deps/lock.json` и
проверяет их. Команды выполняются локально:

```sh
python3 tools/build_public.py test
python3 tools/build_public.py release --target arm
python3 tools/build_public.py release --target arm64
```

Образы создаются как `dist/awg-native-arm.tar.gz` и
`dist/awg-native-arm64.tar.gz`; контрольные суммы — `dist/SHA256SUMS`.
Проверка скачанных файлов в каталоге с `SHA256SUMS`:

```sh
sha256sum -c SHA256SUMS
```

Сверяйте также источник самого файла контрольных сумм: хеш обнаруживает
изменение файла относительно этого списка. Тесты формы требуют Node.js 26+:

```sh
node --test tests/configurator/
python3 -B -m unittest discover -s tests/tooling
```

## Лицензия

Код проекта распространяется по [MIT](LICENSE), Copyright (c) 2026 Kallyanbl4.
Сторонние компоненты сохраняют свои лицензии в `licenses/` и `vendor/`.

## English

An experimental C client for AmneziaWG 3.1, running in a MikroTik RouterOS
container without RouterOS WireGuard. Hardware testing covers RB4011 (ARMv7)
and RB5009 (ARM64) on RouterOS 7.25.1. No broader compatibility, security,
or performance claim is made.

Use the [setup form](https://kallyanbl4.github.io/awg3.1-mikrotik-native/) and
the two installation commands above. Requirements: the `container` package
and `container`, `fetch`, `scheduler` permissions in `device-mode`.
The `$awg` manager supports one peer and a numeric IPv4 `host:port` endpoint;
when invoked directly, the `awg-native-c` binary also supports IPv4 DNS
hostnames, server port ranges (`host:lo-hi`) with port rotation, and fallback
obfuscation profile chains (`--fallback-config`). IPv6 is not routed by `$awg`. The configuration contains a private key and
remains visible in RouterOS exports and container details; remove it before
sharing. Server-management `vpn://` links are rejected; parsing has only been
tested with synthetic links. LAN traffic through the manager's routing rules
has not yet been tested. Installation runs downloaded code as an administrator;
read the scripts before importing them. See [configuration](docs/configuration.md).

Build on a POSIX host with Python 3.12+, Zig 0.16.0, Git, make, and Perl
using `tools/build_public.py`; outputs and `SHA256SUMS` are in `dist/`.
C tests run on Linux; form tests need Node.js 26+. Project license: MIT;
third-party licenses remain in `licenses/` and `vendor/`.
