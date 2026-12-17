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

В `run.py` проверка `test_packet_stream.c` запускает настоящий поток записи
с двумя локальными парами датаграммных сокетов. Адаптер `sendmsg` проверяет
адрес и протокол `nohook` и убирает только адрес назначения перед отправкой
в соединённый AF_UNIX. `writev` и `sendmmsg` вызываются напрямую. Один сокет
для обычных и склеенных кадров позволяет проверить их общий порядок.
Четыре очереди по 56 пакетов проверяют нормальную работу, повтор после
настоящего `EAGAIN`, запрет склейки во время ожидания и запрет с начала
пачки. `packet_stream.py` побайтно сверяет 150 датаграмм из 224 пакетов:
заголовки virtio, Ethernet, IPv4 и TCP, контрольные суммы, переход seq
через ноль, перенос PSH с внутреннего сегмента и данные. В режиме
`--multiflow` (`gso_flows=4`, `gso_tcp=16`) та же программа проверяет
186 датаграмм из 192 пакетов: пачки `sendmmsg` для чистого UDP, чистых
TCP ACK и одиночных кадров между склеенными потоками без `writev`, а
также повтор после `EAGAIN` и откат по `busy-gate`. Сверка заканчивается
на входе ядра, до программной сегментации.

Настоящий пакетный GSO проверяется отдельной командой
`python3 tests/tun_writer/run_packet_gso_netns.py --cc-json '["cc"]'`.
Она создаёт собственные user/net namespace через `unshare --user
--map-root-user --net`, без sudo и Docker. Внутри создаётся одна пара veth;
production-функция `nc_tun_packet_tcp_batch` строит iovec, а отправитель пишет
его в AF_PACKET с PACKET_VNET_HDR без PACKET_QDISC_BYPASS. На приёмной стороне
выключены TSO, GSO и GRO. На передающей стороне отключены TSO/GSO и TX checksum
offload: это заставляет ядро выполнить программную сегментацию и дописать
контрольные суммы до наблюдения через AF_PACKET, как на интерфейсе выхода без
аппаратных offload. Независимая Python-проверка сверяет 4/8/16 сегментов,
порядок seq, короткий последний сегмент, TCP options/PSH, TTL, длины и суммы
IPv4/TCP каждого кадра и SHA-256 склеенных данных. Слоты исходных пакетов
проверяются на неизменность. IP-адреса интерфейсам не назначаются; namespace
уничтожает только свою veth-пару при выходе. Нужны `ip`, `ethtool` и разрешение
ядра/песочницы на user/net namespace и raw packet sockets. При отсутствии
такого контекста команда печатает `NEEDS_CONTEXT` и завершает работу кодом 2;
успешная компиляция при таком отказе не доказывает прохождение интеграции.

`run.py` также запускает детерминированные `run_resume.py` и
`run_coalescing.py`. Новый `test_head_cache.c` проверяет устаревший кэш при
достаточном месте без чтения HEAD и RMW waiting, резерв/commit без лишнего
чтения, прежние полную очередь и resume 1/8/32, точное решение о переливе,
idle и sticky error, насыщение счётчиков и точность high_water. Случаи
повторяются при переходе счётчиков через ноль. Отдельно воспроизведено
обновление кэша через depth между EAGAIN и разоружением waiting: успешное
возобновление не должно вызывать преждевременный EAGAIN на следующем пакете.
Тест не запускает поток и управляет только своим объектом; реальные
межпоточные гонки проверяет `run_resume.py`.

Локальный двухпоточный микрозамер до/после находится в
`tools/lab/tun_writer_enqueue_bench.py`; условия описаны рядом в `.md`.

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
zero-free and armed one-free fallback, filling the ring between the first
failed write and fallback publication, STOP and fatal error before the threshold,
and the baseline single waiting RMW per resume1 release. Public-setter tests
cover every value 1–32, invalid values, live-worker EBUSY and runtime rejection
of thresholds above 1 when coalescing is compiled in. Test aliases gate actual
production functions; they add no production hooks. This is correctness
evidence, not UDP performance or exhaustive scheduler/memory-model evidence.

Тест `test_reservation.c` в `run.py` использует настоящее кольцо и поток с
управляемой записью в локальный AF_UNIX. Он проверяет невидимость резерва,
взаимное исключение с enqueue, release со стиранием без публикации, commit
и kick, полную очередь, пороги resume 1/8/32, один сигнал готовности,
FIFO при переходе unsigned-счётчиков через ноль, release при ошибке потока
и стирание неопубликованного слота при остановке. Спекулятивный отказ reserve
не увеличивает `full`: этот счётчик относится к доставке принятого пакета.
