Автономная проверка `src/linux/loop_wait.c` на настоящих Linux-дескрипторах,
без криптографии, сети, TUN и привилегий:

```sh
python3 tests/loop_wait_real/run.py [--cc-json '["cc"]'] [--ubsan]
```

Проверяются уровневые события чтения и записи `eventfd`, `pipe`, `socketpair`,
`POLLHUP` при `events=0`, стабильный набор без новых `epoll_ctl`, а также закрытие
и создание нового `eventfd` с тем же номером и новой `generation`.
Если песочница запрещает `socketpair`, тест явно пишет `SKIP`; проверки `eventfd`
и `pipe` выполняются в любом случае.
