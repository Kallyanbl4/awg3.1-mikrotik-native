# Установщик AWG. Проверки окружения выполняются до любых изменений.
{
    :if ([:pick [/system/resource/get version] 0 2] != "7.") do={ :put "Нужна RouterOS 7."; :error "AWG_ENV" }
    :if ([:len [/system/package/find where name="container" disabled=no]] != 1) do={ :put "Установите и включите пакет container."; :error "AWG_ENV" }
    :if ([/system/device-mode/get container] != true) do={ :put "В device-mode не разрешён container. Включите его вручную."; :error "AWG_ENV" }
    :if ([/system/device-mode/get fetch] != true) do={ :put "В device-mode не разрешён fetch. Включите его вручную."; :error "AWG_ENV" }
    :if ([/system/device-mode/get scheduler] != true) do={ :put "В device-mode не разрешён scheduler. Включите его вручную."; :error "AWG_ENV" }
    :local arch [/system/resource/get architecture-name]
    :if (($arch != "arm") && ($arch != "arm64")) do={ :put "Поддерживаются только архитектуры arm и arm64."; :error "AWG_ENV" }
    :foreach id in=[/system/script/find where name="awg-lib"] do={ :if ([/system/script/get $id comment] != "awg") do={ :put "Имя awg-lib занято чужим скриптом."; :error "AWG_OWNER" } }
    :foreach id in=[/system/script/find where name="awg-settings"] do={ :if ([/system/script/get $id comment] != "awg") do={ :put "Имя awg-settings занято чужим скриптом."; :error "AWG_OWNER" } }
    :foreach id in=[/system/scheduler/find where name="awg-startup"] do={ :if ([/system/scheduler/get $id comment] != "awg") do={ :put "Имя awg-startup занято чужим заданием."; :error "AWG_OWNER" } }
    :local body ""
    :do {
        :local reply [/tool/fetch url="https://kallyanbl4.github.io/awg3.1-mikrotik-native/awg.rsc" check-certificate=yes output=user as-value]
        :set body ($reply->"data")
        :if (([:len $body] < 100) || ([:len $body] > 64000) || ([:pick $body 0 16] != "# AWG-MANAGER-V1")) do={ :error "AWG_LIBRARY" }
        :local parsed [:parse $body]
    } on-error={ :put "Не удалось загрузить awg.rsc по HTTPS или проверить сценарий. Установка не изменена."; :error "AWG_DOWNLOAD" }
    :local lib [/system/script/find where name="awg-lib" comment="awg"]
    :if ([:len $lib] = 0) do={ /system/script/add name="awg-lib" comment="awg" policy=ftp,read,write,policy,test,sensitive source=$body } else={ /system/script/set $lib source=$body }
    :local startup [/system/scheduler/find where name="awg-startup" comment="awg"]
    :if ([:len $startup] = 0) do={
        /system/scheduler/add name="awg-startup" comment="awg" start-time=startup interval=0s on-event="/system/script/run awg-lib" policy=ftp,read,write,policy,test,sensitive
    } else={ /system/scheduler/set $startup start-time=startup interval=0s on-event="/system/script/run awg-lib" policy=ftp,read,write,policy,test,sensitive disabled=no }
    /system/script/run awg-lib
    :put "Менеджер установлен. Справка: \$awg. Сеть ещё не изменена."
}
