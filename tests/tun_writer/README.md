# TUN writer correctness tests

Linux only, own AF_UNIX datagram sockets and nonblocking pipe; no VPN, privileges,
external networking or affinity. The default project suite covers CLI, netplan,
rebind and live-owner pending clear. These standalone tests cover actual worker
FIFO/copy/capacity/wakeup/STOP, direct-write retry/failure, create/join failure,
stack/guard attributes, fixed reserve, no hot allocation and plaintext wipe.
Тест с подменой отказов также включает TCP offload и удерживает запись
одиночного пакета до публикации соседней пары TCP-сегментов. Он проверяет
нулевой virtio-заголовок одиночных пакетов, неизменность GSO при EINTR/EAGAIN,
отказ всей группы при частичной записи, посегментные счётчики доставки,
отказа и отмены, фиксированный резерв склейки без выделений памяти в потоке
и полное стирание открытого текста. Эти тесты AF_UNIX не проверяют настоящий
TUN GSO или пересылку RouterOS.

Run `python3 tests/tun_writer/run.py --cc-json '["cc"]'`, optionally `--ubsan`.
Use the project pinned compiler for release evidence. Compile aliases apply only
to the fault worker object; test wrappers call the real libc/pthread by default.
A passing run proves these correctness checks, not performance or exhaustive
scheduler/memory-model coverage. No diagnostic macro is enabled.

`run.py` runs its real-thread FIFO/copy/backpressure checks with runtime
resume thresholds 1, 8 and 32, using the same compiled executable.
С теми же порогами он запускает два настоящих потока записи, заимствующих
один дескриптор AF_UNIX: четыре пары полных очередей (512 пакетов) доставляются
без потерь и дублей, с FIFO внутри каждой очереди. Проверяются оба `ready`,
остановка двух заполненных очередей, стирание всех слотов после join и
ошибка только второго потока при продолжающейся работе первого.
Отдельное управляемое чередование взводит `waiting` обеих очередей,
освобождает порог допуска только во второй и проверяет только её `ready`,
после чего повторно принятый пакет доставляется ровно один раз. Проверяется
также глубина при переходе unsigned-счётчиков через ноль. Новый dual-тест
использует `read`/`write` и исходные размеры буферов AF_UNIX; он не требует
разрешения `setsockopt` в песочнице.
`run_resume.py --cc-json '["cc"]'` checks runtime resume thresholds 1, 8 and 32,
optionally with `--ubsan` and `--profile`. Its real worker/socketpair fixture
covers four full FIFO rings without packet loss at each threshold, two armed
pressure episodes, a single notification at each threshold,
admission hysteresis, FIFO across unsigned counter wrap, producer arm after
HEAD release, and arm after a one-free-slot TUN EAGAIN fallback. It also checks
zero-free and armed one-free fallback, STOP and fatal error before the threshold,
and the baseline single waiting RMW per resume1 release. Public-setter tests
cover every value 1–32, invalid values, live-worker EBUSY and runtime rejection
of thresholds above 1 when coalescing is compiled in. Test aliases gate actual
production functions; they add no production hooks. This is correctness
evidence, not UDP performance or exhaustive scheduler/memory-model evidence.
