# AWG-MANAGER-V1
:global awgSettings
:if ([:len [/system/script/find where name="awg-settings" comment="awg"]] = 1) do={ /system/script/run awg-settings }
:global awg do={
    :global awgBusy
    :if ($awgBusy = true) do={ :put "Другая команда awg ещё выполняется."; :return "" }
    :set awgBusy true
    :local run do={
        :global awgSettings
        # Именованные аргументы уже локальны; повторное объявление через :local сделало бы их пустыми.
        :local help do={ :put "\$awg peer \"vpn://...\" | route list имя | route all | route off | restart | stats | update | remove"; :put "\$awg config lan=bridge subnet=192.168.88.0/24 disk=disk1 image=https://..." }
        :local abort do={ :put $1; :error "AWG_ABORT" }
        :local validName do={ :local s [:tostr $1]; :return (([:len $s] > 0) && ([:len $s] <= 64) && ($s ~ "^[A-Za-z0-9_.:-]+\$")) }
        :local validDisk do={ :local s [:tostr $1]; :return (([:len $s] > 0) && ([:len $s] <= 32) && ($s ~ "^[A-Za-z0-9][A-Za-z0-9-]*\$")) }
        :local validURL do={ :local s [:tostr $1]; :return (([:len $s] > 8) && ([:len $s] <= 2048) && ($s ~ "^https://[A-Za-z0-9][A-Za-z0-9./_?&=+:%-]*\$")) }
        :local clone do={ :local copy [:toarray ""]; :foreach key,value in=$1 do={ :set ($copy->$key) $value }; :return $copy }
        :local asPrefix do={
            :local text [:tostr $1]
            :if (($text ~ "^[0-9.]+/[0-9]+\$") != true) do={ :error "AWG_PREFIX" }
            :local slash [:find $text "/"]; :local ip [:toip [:pick $text 0 $slash]]; :local bits [:tonum [:pick $text ($slash + 1) [:len $text]]]
            :if (([:typeof $ip] != "ip") || ([:tostr $ip] != [:pick $text 0 $slash]) || ([:typeof $bits] != "num") || ($bits < 0) || ($bits > 32)) do={ :error "AWG_PREFIX" }
            :local convert [:parse (":return " . [:tostr $ip] . "/" . $bits)]
            :return [$convert]
        }
        :local token do={
            :local message [:tostr $1]; :local key ([:tostr $2] . "=")
            :local pos [:find (" " . $message) (" " . $key)]
            :if ([:typeof $pos] = "nil") do={ :return "" }
            :set pos ($pos + [:len $key]); :local end [:find $message " " $pos]
            :if ([:typeof $end] = "nil") do={ :set end [:len $message] }
            :return [:pick $message $pos $end]
        }
        # Все helpers получают аргументы явно; RouterOS не замыкает локальные переменные.
        :local stopWait do={
            :local cid $1
            :if (([/container/get $cid running] = true) || ([/container/get $cid starting] = true)) do={ /container/stop $cid }
            :local waited 0
            :while (([/container/get $cid stopped] != true) && ($waited < 120)) do={ :delay 1s; :set waited ($waited + 1) }
            :if (([/container/get $cid stopped] != true) || ([/container/get $cid running] = true) || ([/container/get $cid starting] = true) || ([/container/get $cid stopping] = true)) do={ :put "Контейнер не остановился; зависимые объекты сохранены."; :error "AWG_STOP_TIMEOUT" }
        }
        :local startWait do={
            :local cid $1
            /container/start $cid
            :local waited 0
            :while (([/container/get $cid running] != true) && ($waited < 30)) do={ :delay 1s; :set waited ($waited + 1) }
            :if ([/container/get $cid running] != true) do={ :error "AWG_START_TIMEOUT" }
            :delay 2s
            :if ([/container/get $cid running] != true) do={ :error "AWG_EARLY_EXIT" }
        }
        :local save do={
            :global awgSettings
            :local source ":global awgSettings; :set awgSettings {"
            :foreach key in={"disk";"image";"lan";"subnet";"veth";"mode";"list";"source";"endpoint";"mtu";"route";"root";"owned"} do={
                :set source ($source . "\"" . $key . "\"=\"" . ($awgSettings->$key) . "\";")
            }
            :set source ($source . "}")
            :local id [/system/script/find where name="awg-settings" comment="awg"]
            :if ([:len $id] = 0) do={ /system/script/add name="awg-settings" comment="awg" policy=ftp,read,write,policy,test,sensitive source=$source } else={ /system/script/set $id source=$source }
        }
        :local routeOff do={
            :foreach id in=[/ip/firewall/mangle/find where comment="awg-mark"] do={ /ip/firewall/mangle/remove $id }
            :foreach id in=[/ip/firewall/mangle/find where comment="awg-mark-route"] do={ /ip/firewall/mangle/remove $id }
            :foreach id in=[/ip/firewall/mangle/find where comment="awg"] do={ /ip/firewall/mangle/remove $id }
            :foreach id in=[/ip/firewall/nat/find where comment="awg"] do={ /ip/firewall/nat/remove $id }
            :foreach id in=[/ip/firewall/filter/find where comment="awg" chain="forward" out-interface="awg-veth" connection-mark="awg-conn"] do={ /ip/firewall/filter/remove $id }
            # Иначе помеченные соединения зависают без маршрута; клиенты быстрее установят новые.
            :foreach id in=[/ip/firewall/connection/find where connection-mark="awg-conn"] do={ :do { /ip/firewall/connection/remove $id } on-error={} }
        }
        :local applyRoute do={
            :global awgSettings
            :local mode $1; :local list $2
            :if ($mode = "off") do={ :return "" }
            :local subnet ($awgSettings->"subnet"); :local lan ($awgSettings->"lan")
            :local source ($awgSettings->"source"); :local mss ([:tonum ($awgSettings->"mtu")] - 40)
            /ip/firewall/nat/add chain=srcnat action=src-nat connection-mark="awg-conn" out-interface="awg-veth" src-address=$subnet to-addresses=$source comment="awg"
            :local before [/ip/firewall/filter/find where chain="forward"]
            :local rule [/ip/firewall/filter/add chain=forward action=accept connection-mark="awg-conn" in-interface=$lan out-interface="awg-veth" src-address=$subnet comment="awg"]
            :if ([:len $before] > 0) do={ /ip/firewall/filter/move $rule destination=[:pick $before 0] }
            :local anchor [/ip/firewall/mangle/find where chain="prerouting"]
            :if ($mode = "list") do={ :set anchor [/ip/firewall/mangle/find where dst-address-list=$list] }
            :set rule [/ip/firewall/mangle/add chain=forward action=change-mss connection-mark="awg-conn" in-interface="awg-veth" protocol=tcp tcp-flags=syn tcp-mss=($mss + 1 . "-65535") new-mss=$mss comment="awg"]
            :if ([:len $anchor] > 0) do={ /ip/firewall/mangle/move $rule destination=[:pick $anchor 0] }
            :set rule [/ip/firewall/mangle/add chain=forward action=change-mss connection-mark="awg-conn" out-interface="awg-veth" protocol=tcp tcp-flags=syn tcp-mss=($mss + 1 . "-65535") new-mss=$mss comment="awg"]
            :if ([:len $anchor] > 0) do={ /ip/firewall/mangle/move $rule destination=[:pick $anchor 0] }
            :if ($mode = "list") do={
                :set rule [/ip/firewall/mangle/add chain=prerouting action=mark-connection connection-mark=no-mark connection-state=new dst-address-type=!local dst-address-list=$list in-interface=$lan src-address=$subnet new-connection-mark="awg-conn" passthrough=yes comment="awg-mark"]
            } else={
                :set rule [/ip/firewall/mangle/add chain=prerouting action=mark-connection connection-mark=no-mark connection-state=new dst-address-type=!local dst-address=("!" . $subnet) in-interface=$lan src-address=$subnet new-connection-mark="awg-conn" passthrough=yes comment="awg-mark"]
            }
            :if ([:len $anchor] > 0) do={ /ip/firewall/mangle/move $rule destination=[:pick $anchor 0] }
            :set rule [/ip/firewall/mangle/add chain=prerouting action=mark-routing connection-mark="awg-conn" in-interface=$lan src-address=$subnet new-routing-mark="awg" passthrough=no comment="awg-mark-route"]
            :if ([:len $anchor] > 0) do={ /ip/firewall/mangle/move $rule destination=[:pick $anchor 0] }
        }
        # Пути root/stage не могут принадлежать чужому контейнеру или mount.
        :local checkRefs do={
            :local disk $1; :local own $2; :local probe $3; :local backup $4
            :local paths {($disk . "/awg-root-a");($disk . "/awg-root-b");($disk . "/awg-probe-root");($disk . "/awg-stage")}
            :local canonical do={ :local p [:tostr $1]; :if ([:pick $p 0 1] = "/") do={ :set p [:pick $p 1 [:len $p]] }; :if (([:len $p] > 0) && ([:pick $p ([:len $p] - 1)] = "/")) do={ :set p [:pick $p 0 ([:len $p] - 1)] }; :return $p }
            :local overlap do={ :local a $1; :local b $2; :return (($a = $b) || ([:pick $a 0 ([:len $b] + 1)] = ($b . "/")) || (($a != "") && ([:pick $b 0 ([:len $a] + 1)] = ($a . "/")))) }
            :foreach row in=[/container/print as-value] do={
                :local id ($row->".id")
                :if (([:tostr $id] != [:tostr $own]) && ([:tostr $id] != [:tostr $probe]) && ([:tostr $id] != [:tostr $backup])) do={
                    :local root [$canonical [/container/get $id root-dir]]; :local file [$canonical [/container/get $id file]]
                    :foreach path in=$paths do={ :if (([$overlap $root $path] = true) || ([$overlap $file $path] = true)) do={ :put "Чужой контейнер использует каталоги awg; операция остановлена."; :error "AWG_REFERENCE" } }
                    :foreach v in=[/container/get $id interface] do={ :if (($v = "awg-veth") || ($v = "awg-probe-veth")) do={ :error "AWG_REFERENCE" } }
                    :foreach v in=[/container/get $id envlists] do={ :if (($v = "awg-env") || ($v = "awg-probe-env")) do={ :error "AWG_REFERENCE" } }
                }
            }
            :foreach row in=[/container/mounts/print as-value] do={
                :local mount [$canonical [/container/mounts/get ($row->".id") src]]
                :foreach path in=$paths do={ :if ([$overlap $mount $path] = true) do={ :put "Чужое монтирование использует каталог awg; операция остановлена."; :error "AWG_REFERENCE" } }
            }
        }
        :local cleanupProbe do={
            :local disk $1; :local stop $2; :local refs $3; :local own $4
            $refs $disk $own [/container/find where name="awg-probe" comment="awg-probe"] [/container/find where name="awg-backup" comment="awg-update"]
            :foreach id in=[/container/find where name="awg-probe" comment="awg-probe"] do={ $stop $id; /container/remove $id }
            :foreach id in=[/container/envs/find where list="awg-probe-env" key="NC_CONFIG_NEW"] do={ /container/envs/remove $id }
            :foreach id in=[/ip/firewall/filter/find where comment="awg-probe"] do={ /ip/firewall/filter/remove $id }
            :foreach id in=[/ip/address/find where comment="awg-probe"] do={ /ip/address/remove $id }
            :foreach id in=[/interface/veth/find where name="awg-probe-veth" comment="awg-probe"] do={ /interface/veth/remove $id }
            $refs $disk $own "" [/container/find where name="awg-backup" comment="awg-update"]
            :foreach id in=[/file/find where name=($disk . "/awg-probe-root")] do={ /file/remove $id }
        }
        :local cleanupWork do={
            :local disk $1; :local stop $2; :local off $3; :local refs $4
            $refs $disk [/container/find where name="awg" comment="awg"] "" [/container/find where name="awg-backup" comment="awg-update"]
            $off
            :foreach id in=[/container/find where name="awg" comment="awg"] do={ $stop $id; /container/remove $id }
            :foreach id in=[/container/find where name="awg-backup" comment="awg-update"] do={ $stop $id; /container/remove $id }
            $refs $disk "" ""
            :foreach id in=[/container/envs/find where list="awg-env" key="NC_CONFIG"] do={ /container/envs/remove $id }
            :foreach id in=[/ip/firewall/filter/find where comment="awg"] do={ /ip/firewall/filter/remove $id }
            :foreach id in=[/ip/route/find where comment="awg"] do={ /ip/route/remove $id }
            :foreach id in=[/routing/table/find where name="awg" comment="awg"] do={ /routing/table/remove $id }
            :foreach id in=[/ip/address/find where comment="awg"] do={ /ip/address/remove $id }
            :foreach id in=[/interface/veth/find where name="awg-veth" comment="awg"] do={ /interface/veth/remove $id }
        }
        :local freeSubnet do={
            :local reserved $1; :local prefix $2; :local avoid $3
            :for third from=70 to=255 do={
                :local text ("172.31." . $third . ".0/30"); :local net [$prefix $text]; :local host [:toip ("172.31." . $third . ".0")]
                :local free true
                :if ([:tostr $reserved] = $text) do={ :set free false }
                :if ([:len [:tostr $avoid]] > 0) do={
                    :local avoidText [:tostr $avoid]; :local avoidHost [:toip [:pick $avoidText 0 [:find $avoidText "/"]]]
                    :if (($host in [$prefix $avoid]) || ($avoidHost in $net)) do={ :set free false }
                }
                :foreach id in=[/ip/address/find] do={
                    :local existing [/ip/address/get $id address]; :local t [:tostr $existing]; :local ip [:toip [:pick $t 0 [:find $t "/"]]]
                    :if (($ip in $net) || ($host in [$prefix $existing])) do={ :set free false }
                }
                :foreach id in=[/interface/veth/find] do={ :foreach existing in=[/interface/veth/get $id address] do={
                    :local t [:tostr $existing]; :local ip [:toip [:pick $t 0 [:find $t "/"]]]
                    :if (($ip in $net) || ($host in [$prefix $existing])) do={ :set free false }
                } }
                :foreach id in=[/ip/route/find] do={
                    :local existing [/ip/route/get $id dst-address]; :local t [:tostr $existing]
                    :if ($t != "0.0.0.0/0") do={ :local ip [:toip [:pick $t 0 [:find $t "/"]]]; :if (($ip in $net) || ($host in [$prefix $existing])) do={ :set free false } }
                }
                :if ($free) do={ :return $text }
            }
            :error "AWG_NO_SUBNET"
        }
        :local workCommand do={
            :global awgSettings
            :local cidr ($awgSettings->"veth"); :local slash [:find $cidr "/"]; :local base [:toip [:pick $cidr 0 $slash]]
            :local route ($awgSettings->"route"); :local gateway [:tostr ($base | 0.0.0.1)]; :local source ($awgSettings->"source")
            :local workCmd ("--config-env NC_CONFIG --route " . $route . " --router-gateway " . $gateway . " --router-egress-source " . $source . "/32 --tun-writer thread --udp-sender thread --udp-gso on --udp-service-diag off --udp-syscall cheap")
            :if ([/system/resource/get architecture-name] = "arm") do={ :set workCmd ($workCmd . " --clock-source counter") }
            :set workCmd ($workCmd . " --tun-writer-resume 8 --tun-writers 2 --udp-connect --cpu-affinity auto --status-interval 300")
            :return $workCmd
        }
        :local waitCheck do={
            :local cid $1; :local oldLogs $2; :local kind $3; :local getToken $4
            /container/start $cid
            :delay 1s
            :local waited 0
            :while ((([/container/get $cid stopped] != true) || ([/container/get $cid starting] = true) || ([/container/get $cid running] = true) || ([/container/get $cid stopping] = true)) && ($waited < 35)) do={ :delay 1s; :set waited ($waited + 1) }
            :if ([/container/get $cid stopped] != true) do={ :error "AWG_CHECK_TIMEOUT" }
            :local result ""; :local failed false
            :set waited 0
            :while (($result = "") && ($failed = false) && ($waited < 5)) do={
                :foreach lid in=[/log/find where topics~"container"] do={
                    :if ([:typeof [:find $oldLogs $lid]] = "nil") do={
                        :local message [/log/get $lid message]
                        :if ([:pick $message 0 11] = "awg-probe: ") do={
                            :if (($kind = "plan") && ([:typeof [:find $message "config_plan address="]] != "nil")) do={ :set result $message }
                            :if (($kind = "connect") && ([:typeof [:find $message "check_connect result=ok"]] != "nil")) do={ :set result $message }
                            :if (([:typeof [:find $message "config_plan error="]] != "nil") || ([:typeof [:find $message "error field="]] != "nil") || ([:typeof [:find $message "check_connect result=fail"]] != "nil")) do={
                                :local reason [$getToken $message "reason"]; :local hint [$getToken $message "hint"]
                                :if ($reason = "") do={ :set reason "invalid_config" }
                                :if ($hint = "") do={ :set hint "check_config,endpoint,firewall,keys,awg_params" }
                                :if ($reason = "server_access") do={ :put "Ссылка содержит доступ к серверу. Создайте в AmneziaVPN ссылку только для подключения: такие данные нельзя хранить на роутере." } else={
                                    :if (($reason ~ "^[A-Za-z0-9_.,:-]+\$") && ($hint ~ "^[A-Za-z0-9_.,:-]+\$")) do={ :put ("Проверка: reason=" . $reason . " hint=" . $hint) }
                                }
                                :set failed true
                            }
                        }
                    }
                }
                :if (($result = "") && ($failed = false)) do={ :delay 1s; :set waited ($waited + 1) }
            }
            :if (($failed = true) || ($result = "")) do={ :error "AWG_CHECK_FAILED" }
            :return $result
        }
        :if (($command = "") || (($command != "config") && ($command != "peer") && ($command != "route") && ($command != "restart") && ($command != "stats") && ($command != "update") && ($command != "remove"))) do={ $help; :return "" }
        :if (($command = "peer") && ([:pick $arg 0 6] != "vpn://") && ([:pick $arg 0 5] != "awg1:")) do={ $abort "peer принимает только vpn:// или awg1:; строка не применена." }
        :if ([:typeof $awgSettings] != "array") do={
            :set awgSettings {"disk"="disk1";"image"=("https://github.com/Kallyanbl4/awg3.1-mikrotik-native/releases/latest/download/awg-native-" . [/system/resource/get architecture-name] . ".tar.gz");"lan"="bridge";"subnet"="";"veth"="";"mode"="off";"list"="";"source"="";"endpoint"="";"mtu"="1280";"route"="";"root"="awg-root-a";"owned"="0"}
        }
        :if (($command = "config") && ([:len [/container/find where name="awg"]] > 0)) do={ $abort "Сначала удалите установку: менять LAN, диск и образ работающего туннеля нельзя." }
        :if ($command = "config") do={
            :local next [$clone $awgSettings]
            :if ([:len [:tostr $lan]] > 0) do={ :if ([$validName $lan] != true) do={ $abort "Имя LAN содержит недопустимые символы." }; :set ($next->"lan") $lan; :set ($next->"subnet") "" }
            :if ([:len [:tostr $disk]] > 0) do={
                :if ([$validDisk $disk] != true) do={ $abort "Недопустимое имя диска." }
                :if ((($next->"owned") = "1") && ($disk != ($next->"disk"))) do={ $abort ("Перед сменой диска удалите созданные объекты командой \$awg remove и установите менеджер заново.") }
                :set ($next->"disk") $disk
            }
            :if ([:len [:tostr $image]] > 0) do={ :if ([$validURL $image] != true) do={ $abort "Образ: нужен HTTPS URL без кавычек и учётных данных." }; :set ($next->"image") $image }
            :if ([:len [:tostr $subnet]] > 0) do={
                :local value [:tostr $subnet]
                :if ((($value ~ "^[0-9.]+/[0-9]+\$") != true) || ([:typeof [$asPrefix $value]] != "ip-prefix") || ([:pick $value ([:find $value "/"] + 1) [:len $value]] = "0")) do={ $abort "LAN: нужна IPv4-подсеть с префиксом 1–32." }
                :local prefix [$asPrefix $value]; :local bits [:tonum [:pick $value ([:find $value "/"] + 1) [:len $value]]]
                :local ip [:toip [:pick $value 0 [:find $value "/"]]]; :local mask (255.255.255.255 << (32 - $bits))
                :local last ($ip | (~$mask))
                :if ((($ip & $mask) != $ip) || ($ip in 0.0.0.0/8) || ($ip in 127.0.0.0/8) || ($ip in 169.254.0.0/16) || ($ip in 224.0.0.0/3) || ($last in 224.0.0.0/3)) do={ $abort "LAN: нужна выровненная unicast IPv4-подсеть." }
                :set ($next->"subnet") [:tostr $prefix]
            }
            :set ($next->"veth") ""
            :set awgSettings $next
        }
        :local disk ($awgSettings->"disk"); :local lan ($awgSettings->"lan")
        :if (([$validDisk $disk] != true) || ([$validName $lan] != true) || ([$validURL ($awgSettings->"image")] != true)) do={ $abort "Недопустимые настройки awg-settings; исправьте их командой config." }
        :if (($command = "config") || ($command = "peer") || ($command = "update")) do={
            :if ([:len [/file/find where name=$disk]] != 1) do={ $abort ("Диск не найден. Укажите его через \$awg config disk=...") }
            :if ([:len [/interface/find where name=$lan]] != 1) do={ $abort ("Интерфейс LAN не найден. Укажите его через \$awg config lan=...") }
            :if (($awgSettings->"subnet") = "") do={
                :local addresses [/ip/address/find where interface=$lan disabled=no]
                :if ([:len $addresses] != 1) do={ $abort "У LAN нет единственного IPv4-адреса; задайте subnet=... явно." }
                :local aid [:pick $addresses 0]; :local address [:tostr [/ip/address/get $aid address]]
                :set ($awgSettings->"subnet") ([:tostr [/ip/address/get $aid network]] . [:pick $address [:find $address "/"] [:len $address]])
            }
            :if (($awgSettings->"veth") = "") do={ :set ($awgSettings->"veth") [$freeSubnet "" $asPrefix ($awgSettings->"subnet")] }
        }
        :if ($command = "config") do={ $save; :put "Настройки сохранены; сеть не изменена."; :return "" }
        :local stage ($disk . "/awg-stage"); :local imageFile ($stage . "/image.tar.gz")
        :local cid [/container/find where name="awg" comment="awg"]
        :if ($command = "stats") do={
            :if ([:len $cid] != 1) do={ :put "Контейнер awg не установлен."; :return "" }
            :local state "остановлен"
            :if ([/container/get $cid running] = true) do={ :set state "работает" }
            :if ([/container/get $cid starting] = true) do={ :set state "запускается" }
            :if ([/container/get $cid stopping] = true) do={ :set state "останавливается" }
            :put ("Контейнер awg: " . $state)
            :foreach iface in=[/interface/find where name="awg-veth"] do={ :put ("Интерфейс awg-veth: принято " . [/interface/get $iface rx-byte] . " байт, передано " . [/interface/get $iface tx-byte] . " байт") }
            :local status ""
            :foreach lid in=[/log/find where message~"^awg: status "] do={ :set status [/log/get $lid message] }
            :if ($status = "") do={ :put "Строки status в журнале ещё нет (интервал 300 секунд); время работы пока неизвестно." } else={
                :put ("Последний status из журнала: время работы, с: " . [$token $status "uptime_s"] . "; состояние протокола: " . [$token $status "state"] . "; возраст handshake, с: " . [$token $status "handshake_age_s"])
                :put ("Рукопожатия: " . [$token $status "handshakes"] . "; rekey: " . [$token $status "rekeys"] . "; потери: " . [$token $status "drops"])
                :put ("Приём: " . [$token $status "rx_bytes"] . " байт / " . [$token $status "rx_packets"] . " пакетов; передача: " . [$token $status "tx_bytes"] . " байт / " . [$token $status "tx_packets"] . " пакетов")
            }
            :put ("Маршрут: " . ($awgSettings->"mode") . " " . ($awgSettings->"list") . "; соединений awg-conn: " . [:len [/ip/firewall/connection/find where connection-mark="awg-conn"]])
            :return ""
        }
        :if ($command = "restart") do={
            :if ([:len $cid] != 1) do={ $abort "Контейнер awg не установлен." }
            $stopWait $cid; $startWait $cid
            :put "Контейнер awg перезапущен."; :return ""
        }
        :if ($command = "route") do={
            :if (($arg != "list") && ($arg != "all") && ($arg != "off")) do={ $help; :return "" }
            :if ($arg = "list") do={
                :if ([$validName $arg2] != true) do={ $abort "Имя списка содержит недопустимые символы." }
                :if ([:len [/ip/firewall/address-list/find where list=$arg2 disabled=no]] = 0) do={ $abort "Список адресов отсутствует или пуст." }
            }
            :if (($arg != "off") && (([:len $cid] != 1) || ([/container/get $cid running] != true))) do={ $abort "Сначала настройте и запустите peer." }
            :if (($arg = "off") && ([:len $cid] = 0) && (($awgSettings->"owned") != "1")) do={
                :set ($awgSettings->"mode") "off"; :set ($awgSettings->"list") ""; $save
                :put "Режим IPv4: off. Собственная установка туннеля ещё не создавалась."; :return ""
            }
            :local oldMode ($awgSettings->"mode"); :local oldList ($awgSettings->"list")
            $routeOff
            :do { $applyRoute $arg $arg2 } on-error={ $routeOff; $applyRoute $oldMode $oldList; :error "AWG_ROUTE" }
            :set ($awgSettings->"mode") $arg; :set ($awgSettings->"list") ""
            :if ($arg = "list") do={ :set ($awgSettings->"list") $arg2 }
            $save
            :if ($arg = "all") do={ :put "Внимание: IPv6 этой командой не направляется." }
            :put ("Режим IPv4: " . $arg . ". Применяется к новым соединениям."); :return ""
        }
        :if ($command = "remove") do={
            # owned ставится только после успешного первого preflight, до первой мутации файлов/сети.
            :if (([:len $cid] > 0) || (($awgSettings->"owned") = "1")) do={
            $cleanupProbe $disk $stopWait $checkRefs $cid
            $cleanupWork $disk $stopWait $routeOff $checkRefs
            $checkRefs $disk "" ""
            # Удаляются только явно принадлежащие менеджеру файлы. Чужие вложения stage сохраняются.
            :foreach path in={($disk . "/awg-probe-root");($disk . "/awg-root-a");($disk . "/awg-root-b");$imageFile;($stage . "/image-new.tar.gz");($stage . "/image-prev.tar.gz");($stage . "/awg-new.rsc")} do={ :foreach id in=[/file/find where name=$path] do={ /file/remove $id } }
            :local empty true
            :foreach row in=[/file/print as-value] do={ :local fn ($row->"name"); :if ([:pick $fn 0 ([:len $stage] + 1)] = ($stage . "/")) do={ :set empty false } }
            :if ($empty) do={ :foreach id in=[/file/find where name=$stage] do={ /file/remove $id } }
            }
            :foreach id in=[/system/scheduler/find where name="awg-startup" comment="awg"] do={ /system/scheduler/remove $id }
            :foreach id in=[/system/script/find where name="awg-settings" comment="awg"] do={ /system/script/remove $id }
            :foreach id in=[/system/script/find where name="awg-lib" comment="awg"] do={ /system/script/remove $id }
            :global awg; :set awg; :set awgSettings
            :put "Объекты awg удалены."; :return ""
        }
        # peer/update: сначала проверяем владение и ссылки, затем создаём только временный стенд.
        :if ([:len [/container/find where name="awg"]] != [:len $cid]) do={ $abort "Имя контейнера awg занято чужим объектом." }
        :foreach managerScriptName in={"awg-lib";"awg-settings"} do={ :foreach id in=[/system/script/find where name=$managerScriptName] do={ :if ([/system/script/get $id comment] != "awg") do={ $abort "Имя скрипта awg занято чужим объектом." } } }
        :if ($command = "update") do={ :if ([:len $cid] != 1) do={ $abort "Сначала настройте peer; обновлять пока нечего." } }
        :if ([:len $cid] = 0) do={
            :set ($awgSettings->"veth") [$freeSubnet "" $asPrefix ($awgSettings->"subnet")]
            :if (([:len [/interface/find where name="awg-veth"]] > 0) || ([:len [/routing/table/find where name="awg"]] > 0) || ([:len [/container/envs/find where list="awg-env"]] > 0)) do={ $abort "Имя awg-veth, таблица awg или awg-env уже занято; установка остановлена." }
            :foreach menu in={"/interface";"/ip/address";"/ip/route";"/routing/table";"/ip/firewall/filter";"/ip/firewall/nat";"/ip/firewall/mangle"} do={
                :foreach comment in={"awg";"awg-mark";"awg-mark-route"} do={
                    :local find [:parse (":return [" . $menu . "/find where comment=\"" . $comment . "\"]")]
                    :if ([:len [$find]] > 0) do={ $abort "Есть объекты с зарезервированным комментарием awg; ничего не изменено." }
                }
            }
            :if (([:len [/ip/firewall/filter/find where chain="awg-out"]] > 0) || ([:len [/ip/firewall/filter/find where jump-target="awg-out"]] > 0)) do={ $abort "Цепочка awg-out уже занята." }
            :if (([:len [/ip/firewall/mangle/find where new-connection-mark="awg-conn"]] > 0) || ([:len [/ip/firewall/mangle/find where new-routing-mark="awg"]] > 0) || ([:len [/ip/firewall/connection/find where connection-mark="awg-conn"]] > 0)) do={ $abort "Метка awg-conn или awg уже используется." }
            :foreach menu in={"/ip/firewall/filter";"/ip/firewall/nat";"/ip/firewall/mangle"} do={
                :local markRefs [:parse (":return [" . $menu . "/find where connection-mark=\"awg-conn\"]")]
                :local routeRefs [:parse (":return [" . $menu . "/find where routing-mark=\"awg\"]")]
                :if (([:len [$markRefs]] > 0) || ([:len [$routeRefs]] > 0)) do={ $abort "Зарезервированные метки awg уже используются чужими правилами." }
            }
            :foreach path in={($disk . "/awg-root-a");($disk . "/awg-root-b")} do={ :if ([:len [/file/find where name=$path]] > 0) do={ $abort "Каталог awg-root уже существует; проверьте прежнюю установку вручную." } }
        } else={
            :if (([:len [/interface/veth/find where name="awg-veth" comment="awg"]] != 1) || ([:len [/routing/table/find where name="awg" comment="awg"]] != 1) || ([:len [/container/envs/find where list="awg-env" key="NC_CONFIG"]] != 1)) do={ $abort "Объекты awg неполны; автоматическая замена остановлена." }
        }
        :if (([:len [/container/find where name="awg-probe"]] > 0) || ([:len [/interface/find where name="awg-probe-veth"]] > 0) || ([:len [/container/envs/find where list="awg-probe-env"]] > 0) || ([:len [/file/find where name=($disk . "/awg-probe-root")]] > 0) || ([:len [/ip/firewall/filter/find where chain="awg-probe-out"]] > 0) || ([:len [/ip/firewall/filter/find where jump-target="awg-probe-out"]] > 0) || ([:len [/ip/firewall/filter/find where comment="awg-probe"]] > 0) || ([:len [/ip/address/find where comment="awg-probe"]] > 0)) do={ $abort "Временные имена awg-probe заняты; проверьте остатки предыдущей команды." }
        $checkRefs $disk $cid
        :foreach id in=[/file/find where name=$stage] do={ :if ([/file/get $id type] != "directory") do={ $abort "Путь awg-stage занят файлом." } }
        :foreach row in=[/file/print as-value] do={
            :local fn ($row->"name")
            :if (([:pick $fn 0 ([:len $stage] + 1)] = ($stage . "/")) && ($fn != $imageFile)) do={ $abort "В awg-stage есть посторонние или временные файлы; операция остановлена." }
        }
        :local lanPrefix [$asPrefix ($awgSettings->"subnet")]; :local mainPrefix [$asPrefix ($awgSettings->"veth")]
        :local lanText ($awgSettings->"subnet"); :local mainText ($awgSettings->"veth")
        :local lanBase [:toip [:pick $lanText 0 [:find $lanText "/"]]]; :local mainBase [:toip [:pick $mainText 0 [:find $mainText "/"]]]
        :if (($mainBase in $lanPrefix) || ($lanBase in $mainPrefix)) do={ $abort "Подсеть LAN пересекается с awg-veth; установка остановлена." }
        :if ([:len [/container/find where name="awg-backup"]] > 0) do={ $abort "Имя awg-backup занято; проверьте незавершённое обновление вручную." }
        :local probeSubnet [$freeSubnet ($awgSettings->"veth") $asPrefix ($awgSettings->"subnet")]
        :local probeImage $imageFile; :local nextImage ($stage . "/image-new.tar.gz"); :local nextLib ($stage . "/awg-new.rsc")
        :local newBody ""
        :set ($awgSettings->"owned") "1"
        $save
        :local fetched false
        :do {
            :if ([:len [/file/find where name=$stage]] = 0) do={ /file/add name=$stage type=directory }
            :if ($command = "update") do={
                /tool/fetch url="https://kallyanbl4.github.io/awg3.1-mikrotik-native/awg.rsc" dst-path=$nextLib check-certificate=yes
                :set newBody [/file/get [/file/find where name=$nextLib] contents]
                :if (([:len $newBody] < 100) || ([:len $newBody] > 64000) || ([:pick $newBody 0 16] != "# AWG-MANAGER-V1")) do={ :error "AWG_LIBRARY" }
                :local parsed [:parse $newBody]
                /tool/fetch url=($awgSettings->"image") dst-path=$nextImage check-certificate=yes
                :set probeImage $nextImage
            } else={
                :if ([:len [/file/find where name=$imageFile]] = 0) do={
                    :set fetched true
                    /tool/fetch url=($awgSettings->"image") dst-path=$imageFile check-certificate=yes
                }
            }
            :if (([:len [/file/find where name=$probeImage]] != 1) || ([/file/get [/file/find where name=$probeImage] size] = 0)) do={ :error "AWG_IMAGE" }
        } on-error={
            :foreach id in=[/file/find where name=$nextImage] do={ /file/remove $id }
            :foreach id in=[/file/find where name=$nextLib] do={ /file/remove $id }
            :if ($fetched) do={ :foreach id in=[/file/find where name=$imageFile] do={ /file/remove $id } }
            $abort "Не удалось загрузить образ/сценарий по HTTPS. Проверьте URL, наличие релиза и место на диске; туннель не изменён."
        }
        :local line $arg
        :if ($command = "update") do={ :set line [/container/envs/get [/container/envs/find where list="awg-env" key="NC_CONFIG"] value] }
        :local plan ""; :local planAddress ""; :local planEndpoint ""; :local planMTU ""
        :local probeBase [:toip [:pick $probeSubnet 0 [:find $probeSubnet "/"]]]
        :local probeGateway [:tostr ($probeBase | 0.0.0.1)]; :local probeHost [:tostr ($probeBase | 0.0.0.2)]
        :local probeOK false
        :do {
            /interface/veth/add name="awg-probe-veth" address=($probeHost . "/30") gateway=$probeGateway comment="awg-probe"
            /ip/address/add address=($probeGateway . "/30") interface="awg-probe-veth" comment="awg-probe"
            # envs не имеет поля comment; владение — точная пара list/key и проверка ссылок выше.
            /container/envs/add list="awg-probe-env" key="NC_CONFIG_NEW" value=$line
            /container/add name="awg-probe" comment="awg-probe" file=$probeImage interface="awg-probe-veth" root-dir=($disk . "/awg-probe-root") mountlists="" envlists="awg-probe-env" start-on-boot=no logging=yes entrypoint="/awg-native-c" cmd="--config-env NC_CONFIG_NEW --check-config --print-plan"
            :local probe [/container/find where name="awg-probe" comment="awg-probe"]
            :local waited 0
            :while (([/container/get $probe stopped] != true) && ($waited < 180)) do={ :delay 1s; :set waited ($waited + 1) }
            :if ([/container/get $probe stopped] != true) do={ :error "AWG_IMPORT_TIMEOUT" }
            :local oldLogs [/log/find]
            :set plan [$waitCheck $probe $oldLogs "plan" $token]
            :set planAddress [$token $plan "address"]; :set planEndpoint [$token $plan "endpoint"]; :set planMTU [$token $plan "mtu"]
            :if ([$token $plan "allowed_default"] != "1") do={ $abort "В AllowedIPs нужен 0.0.0.0/0; туннель не изменён." }
            :if ((($planAddress ~ "^[0-9.]+/[0-9]+\$") != true) || (($planEndpoint ~ "^[0-9.]+:[0-9]+\$") != true)) do={ $abort "Нужны единственный IPv4 Address и числовой IPv4 Endpoint." }
            # Префикс Address ни на что не влияет: на роутере адрес всегда назначается как /32.
            :set planAddress ([:pick $planAddress 0 [:find $planAddress "/"]] . "/32")
            :local src [:toip [:pick $planAddress 0 [:find $planAddress "/"]]]
            :local server [:toip [:pick $planEndpoint 0 [:find $planEndpoint ":"]]]
            :local port [:tonum [:pick $planEndpoint ([:find $planEndpoint ":"] + 1) [:len $planEndpoint]]]
            :local mtu [:tonum $planMTU]
            :if (([:typeof $src] != "ip") || ([:typeof $server] != "ip") || ($src in 0.0.0.0/8) || ($src in 127.0.0.0/8) || ($src in 169.254.0.0/16) || ($src in 224.0.0.0/3) || ($server in 0.0.0.0/8) || ($server in 127.0.0.0/8) || ($server in 169.254.0.0/16) || ($server in 224.0.0.0/3) || ($port < 1) || ($port > 65535) || ($mtu < 68) || ($mtu > 65535)) do={ $abort "Address, Endpoint или MTU не подходят для IPv4-политики." }
            :local lanNet [$asPrefix ($awgSettings->"subnet")]; :local mainNet [$asPrefix ($awgSettings->"veth")]; :local probeNet [$asPrefix $probeSubnet]
            :if (($src = $server) || ($src in $lanNet) || ($server in $lanNet) || ($src in $mainNet) || ($server in $mainNet) || ($src in $probeNet) || ($server in $probeNet)) do={ $abort "Address или Endpoint пересекается с LAN/veth либо совпадает друг с другом." }
            :foreach id in=[/ip/address/find] do={
                :local value [:tostr [/ip/address/get $id address]]; :local host [:toip [:pick $value 0 [:find $value "/"]]]
                :if (($host = $src) && ([/ip/address/get $id interface] != "awg-veth")) do={ $abort "Address уже назначен другому интерфейсу." }
            }
            :foreach id in=[/interface/veth/find] do={ :foreach address in=[/interface/veth/get $id address] do={ :local value [:tostr $address]; :if ([:toip [:pick $value 0 [:find $value "/"]]] = $src) do={ $abort "Address уже назначен другому veth." } } }
            :foreach id in=[/ip/route/find] do={
                :if (([:tostr [/ip/route/get $id dst-address]] = $planAddress) && ([/ip/route/get $id comment] != "awg")) do={
                    :local ownConnected (([/ip/route/get $id dynamic] = true) && ([:tostr [/ip/route/get $id gateway]] = "awg-veth") && ([:len [/ip/address/find where address=$planAddress interface="awg-veth" comment="awg"]] = 1))
                    :if ($ownConnected != true) do={ $abort "Маршрут Address /32 уже существует." }
                }
            }
            :if ($command = "peer") do={
                /ip/firewall/filter/add chain="awg-probe-out" action=accept in-interface="awg-probe-veth" protocol=udp src-address=$probeHost dst-address=$server dst-port=$port comment="awg-probe"
                /ip/firewall/filter/add chain="awg-probe-out" action=drop comment="awg-probe"
                :local before [/ip/firewall/filter/find where chain="forward"]
                :local jump [/ip/firewall/filter/add chain=forward action=jump jump-target="awg-probe-out" in-interface="awg-probe-veth" comment="awg-probe"]
                :if ([:len $before] > 0) do={ /ip/firewall/filter/move $jump destination=[:pick $before 0] }
                $stopWait $probe
                :if ([/container/get $probe stopped] != true) do={ :error "AWG_STOP_REQUIRED" }
                /container/set $probe cmd="--config-env NC_CONFIG_NEW --check-connect" start-on-boot=no
                :set oldLogs [/log/find]
                :local checked [$waitCheck $probe $oldLogs "connect" $token]
            }
            :set probeOK true
        } on-error={ :set probeOK false }
        $cleanupProbe $disk $stopWait $checkRefs $cid
        :if ($probeOK != true) do={
            :foreach id in=[/file/find where name=$nextImage] do={ /file/remove $id }
            :foreach id in=[/file/find where name=$nextLib] do={ /file/remove $id }
            $abort "Проверка не пройдена; туннель не изменён."
        }
        :local oldSettings [$clone $awgSettings]
        :local oldMode ($awgSettings->"mode"); :local oldList ($awgSettings->"list")
        :local oldLine ""; :local oldCmd ""; :local wasRunning false
        :local oldBody [/system/script/get [/system/script/find where name="awg-lib" comment="awg"] source]
        :local oldBoot false
        :if ([:len $cid] = 1) do={ :set oldBoot [/container/get $cid start-on-boot] }
        :if ([:len $cid] = 1) do={ :set oldLine [/container/envs/get [/container/envs/find where list="awg-env" key="NC_CONFIG"] value]; :set oldCmd [/container/get $cid cmd]; :set wasRunning ([/container/get $cid running] = true) }
        :local source [:pick $planAddress 0 [:find $planAddress "/"]]
        :local server [:pick $planEndpoint 0 [:find $planEndpoint ":"]]; :local port [:tonum [:pick $planEndpoint ([:find $planEndpoint ":"] + 1) [:len $planEndpoint]]]
        :local mainSubnet ($awgSettings->"veth"); :local base [:toip [:pick $mainSubnet 0 [:find $mainSubnet "/"]]]
        :local gateway [:tostr ($base | 0.0.0.1)]; :local host [:tostr ($base | 0.0.0.2)]
        :local route ""
        :foreach prefix in={"192.0.2.";"198.51.100.";"203.0.113."} do={
            :for n from=1 to=254 do={
                :local ip [:toip ($prefix . $n)]
                :if (($route = "") && ($ip != [:toip $source]) && ($ip != [:toip $server]) && !($ip in [$asPrefix ($awgSettings->"subnet")]) && !($ip in [$asPrefix $mainSubnet])) do={ :set route ([:tostr $ip] . "/32") }
            }
        }
        :if ($route = "") do={
            :foreach id in=[/file/find where name=$nextImage] do={ /file/remove $id }
            :foreach id in=[/file/find where name=$nextLib] do={ /file/remove $id }
            $abort "Не удалось выбрать служебный /32 вне LAN/veth/Endpoint/Address."
        }
        :local replaced false; :local renamedImage false; :local newRoot ""; :local committed false; :local libraryChanged false
        :do {
            :if ($command = "update") do={
                :set newRoot "awg-root-a"; :if (($awgSettings->"root") = "awg-root-a") do={ :set newRoot "awg-root-b" }
                :if ([:len [/file/find where name=($disk . "/" . $newRoot)]] > 0) do={ :error "AWG_ROOT_BUSY" }
                # Временное имя сохраняет готовый старый rootfs; откат не требует повторного импорта.
                $stopWait $cid
                :if ([/container/get $cid stopped] != true) do={ :error "AWG_STOP_REQUIRED" }
                /container/set $cid name="awg-backup" comment="awg-update" start-on-boot=no
                :set replaced true
                /file/set [/file/find where name=$imageFile] name=($stage . "/image-prev.tar.gz")
                :set renamedImage true
                /file/set [/file/find where name=$nextImage] name=$imageFile
                /container/add name="awg" comment="awg" file=$imageFile interface="awg-veth" root-dir=($disk . "/" . $newRoot) mountlists="" envlists="awg-env" start-on-boot=no logging=yes entrypoint="/awg-native-c" cmd=$oldCmd
                :set cid [/container/find where name="awg" comment="awg"]
                :local waited 0
                :while (([/container/get $cid stopped] != true) && ($waited < 180)) do={ :delay 1s; :set waited ($waited + 1) }
                :if ([/container/get $cid stopped] != true) do={ :error "AWG_IMPORT_TIMEOUT" }
                $stopWait $cid
                :if ([/container/get $cid stopped] != true) do={ :error "AWG_STOP_REQUIRED" }
                /container/set $cid start-on-boot=yes
                $startWait $cid
                /system/script/set [/system/script/find where name="awg-lib" comment="awg"] source=$newBody
                :set libraryChanged true
                /system/script/run awg-lib
                :set ($awgSettings->"root") $newRoot
                $save
                :set committed true
            } else={
                :set ($awgSettings->"source") $source; :set ($awgSettings->"endpoint") $planEndpoint; :set ($awgSettings->"mtu") $planMTU; :set ($awgSettings->"route") $route
                :local cmd [$workCommand]
                :if ([:len $cid] = 0) do={
                    /interface/veth/add name="awg-veth" address=($host . "/30") gateway=$gateway comment="awg"
                    /ip/address/add address=($gateway . "/30") interface="awg-veth" comment="awg"
                    /ip/address/add address=($source . "/32") interface="awg-veth" comment="awg"
                    /routing/table/add fib name="awg" comment="awg"
                    /ip/route/add dst-address=0.0.0.0/0 gateway=($host . "@main") routing-table="awg" distance=1 comment="awg"
                    /ip/route/add dst-address=0.0.0.0/0 blackhole routing-table="awg" distance=254 comment="awg"
                    /ip/firewall/filter/add chain="awg-out" action=accept in-interface="awg-veth" protocol=udp src-address=$host dst-address=$server dst-port=$port comment="awg"
                    /ip/firewall/filter/add chain="awg-out" action=accept connection-mark="awg-conn" connection-state=established,related in-interface="awg-veth" dst-address=($awgSettings->"subnet") comment="awg"
                    /ip/firewall/filter/add chain="awg-out" action=drop comment="awg"
                    :local before [/ip/firewall/filter/find where chain="forward"]
                    :local jump [/ip/firewall/filter/add chain=forward action=jump jump-target="awg-out" in-interface="awg-veth" comment="awg"]
                    :if ([:len $before] > 0) do={ /ip/firewall/filter/move $jump destination=[:pick $before 0] }
                    /container/envs/add list="awg-env" key="NC_CONFIG" value=$line
                    /container/add name="awg" comment="awg" file=$imageFile interface="awg-veth" root-dir=($disk . "/" . ($awgSettings->"root")) mountlists="" envlists="awg-env" start-on-boot=no logging=yes entrypoint="/awg-native-c" cmd=$cmd
                    :set cid [/container/find where name="awg" comment="awg"]
                    :local waited 0
                    :while (([/container/get $cid stopped] != true) && ($waited < 180)) do={ :delay 1s; :set waited ($waited + 1) }
                    :if ([/container/get $cid stopped] != true) do={ :error "AWG_IMPORT_TIMEOUT" }
                } else={
                    $stopWait $cid
                    $routeOff
                    /container/envs/set [/container/envs/find where list="awg-env" key="NC_CONFIG"] value=$line
                    :foreach id in=[/ip/address/find where interface="awg-veth" comment="awg"] do={ :if ([:tostr [/ip/address/get $id address]] != ($gateway . "/30")) do={ /ip/address/remove $id } }
                    /ip/address/add address=($source . "/32") interface="awg-veth" comment="awg"
                    /ip/firewall/filter/set [/ip/firewall/filter/find where chain="awg-out" action=accept protocol=udp comment="awg"] dst-address=$server dst-port=$port
                }
                $stopWait $cid
                :if ([/container/get $cid stopped] != true) do={ :error "AWG_STOP_REQUIRED" }
                /container/set $cid cmd=$cmd start-on-boot=yes
                $startWait $cid
                $applyRoute $oldMode $oldList
                $save
            }
        } on-error={
            :local recovered true
            :do {
                :if (($command = "update") && ([:len [/container/find where name="awg-backup" comment="awg-update"]] = 1)) do={ :set replaced true }
                :if (($command = "update") && ($replaced != true)) do={
                    # stop мог пройти, даже если следующее переименование было отклонено.
                    :set cid [/container/find where name="awg" comment="awg"]
                    $stopWait $cid
                    :if ([/container/get $cid stopped] != true) do={ :error "AWG_STOP_REQUIRED" }
                    /container/set $cid start-on-boot=$oldBoot
                    :if ($wasRunning) do={ $startWait $cid }
                }
                :if (($command = "update") && $replaced) do={
                    :foreach id in=[/container/find where name="awg" comment="awg"] do={ $stopWait $id; /container/remove $id }
                    :if ($renamedImage) do={
                        :foreach id in=[/file/find where name=$imageFile] do={ /file/remove $id }
                        /file/set [/file/find where name=($stage . "/image-prev.tar.gz")] name=$imageFile
                    }
                    :set cid [/container/find where name="awg-backup" comment="awg-update"]
                    $stopWait $cid
                    :if ([/container/get $cid stopped] != true) do={ :error "AWG_STOP_REQUIRED" }
                    /container/set $cid name="awg" comment="awg" start-on-boot=$oldBoot
                    :if ($wasRunning) do={ $startWait $cid }
                    $checkRefs $disk $cid ""
                    :foreach id in=[/file/find where name=($disk . "/" . $newRoot)] do={ /file/remove $id }
                }
                :if ($command = "peer") do={
                    :if ($oldLine = "") do={ $cleanupWork $disk $stopWait $routeOff $checkRefs; :foreach id in=[/file/find where name=($disk . "/" . ($awgSettings->"root"))] do={ /file/remove $id } } else={
                        $stopWait $cid; $routeOff
                        /container/envs/set [/container/envs/find where list="awg-env" key="NC_CONFIG"] value=$oldLine
                        :foreach id in=[/ip/address/find where interface="awg-veth" comment="awg"] do={ :if ([:tostr [/ip/address/get $id address]] != ($gateway . "/30")) do={ /ip/address/remove $id } }
                        /ip/address/add address=(($oldSettings->"source") . "/32") interface="awg-veth" comment="awg"
                        :local endpoint ($oldSettings->"endpoint"); :local colon [:find $endpoint ":"]
                        /ip/firewall/filter/set [/ip/firewall/filter/find where chain="awg-out" action=accept protocol=udp comment="awg"] dst-address=[:pick $endpoint 0 $colon] dst-port=[:pick $endpoint ($colon + 1) [:len $endpoint]]
                        :set awgSettings $oldSettings
                        $stopWait $cid
                        :if ([/container/get $cid stopped] != true) do={ :error "AWG_STOP_REQUIRED" }
                        /container/set $cid cmd=$oldCmd start-on-boot=$oldBoot
                        :if ($wasRunning) do={ $startWait $cid }
                        $applyRoute $oldMode $oldList
                    }
                }
                :if ($libraryChanged) do={ /system/script/set [/system/script/find where name="awg-lib" comment="awg"] source=$oldBody; /system/script/run awg-lib }
                :set awgSettings $oldSettings
                $save
                :foreach id in=[/file/find where name=$nextImage] do={ /file/remove $id }
                :foreach id in=[/file/find where name=$nextLib] do={ /file/remove $id }
            } on-error={ :set recovered false }
            :if ($recovered) do={ $abort "Применение не удалось; прежние настройки восстановлены." } else={ $routeOff; $abort "Применение и откат не завершены; правила переключения сняты. Проверьте awg и журнал вручную." }
        }
        :if (($command = "update") && $committed) do={
            :local cleaned true
            :do {
                :foreach id in=[/container/find where name="awg-backup" comment="awg-update"] do={ $stopWait $id; /container/remove $id }
                $checkRefs $disk $cid ""
                :foreach id in=[/file/find where name=($disk . "/" . ($oldSettings->"root"))] do={ /file/remove $id }
                :foreach id in=[/file/find where name=($stage . "/image-prev.tar.gz")] do={ /file/remove $id }
                :foreach id in=[/file/find where name=$nextLib] do={ /file/remove $id }
            } on-error={ :set cleaned false }
            :if ($cleaned != true) do={ :put "Обновление применено; старые файлы/awg-backup удалены не полностью. Проверьте их вручную."; :return "" }
        }
        :if ($command = "update") do={ :put "Сценарий и образ обновлены, настройки сохранены." } else={ :put "Подключение проверено, peer применён. Режим маршрута сохранён; для первого включения: \$awg route list имя или route all." }
    }
    :onerror failure in={ $run command=$1 arg=$2 arg2=$3 lan=$lan subnet=$subnet disk=$disk image=$image } do={
        :if ([:typeof [:find $failure "AWG_ABORT"]] = "nil") do={ :put "Команда awg прервана. Проверьте журнал контейнера и свободное место." }
    }
    :set awgBusy false
    :if ([:len [/system/script/find where name="awg-lib" comment="awg"]] = 0) do={ :set awgBusy }
}
