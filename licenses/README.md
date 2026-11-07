# Лицензии сторонних компонентов

Лицензия MIT проекта не заменяет лицензии сторонних компонентов.
Версии и commit закреплены в `deps/lock.json`.

- `OpenSSL.Apache-2.0.txt`: OpenSSL 4.0.3, Apache-2.0.
- `libsodium.ISC.txt`: libsodium 1.0.22, ISC.
- `wireguard-lwip.BSD-3-Clause.txt`: исходное C-ядро, BSD-3-Clause.
- `amneziawg-go.MIT.txt`: эталон и источник тестовых векторов, MIT.
- `musl.COPYRIGHT.txt`: условия musl из Zig 0.16.0.
- `Zig.MIT.txt`: Zig 0.16.0 и compiler runtime, MIT.

Лицензионные заголовки исходного C-ядра сохранены в `vendor/`.
Go не включён в исполняемый файл клиента.
