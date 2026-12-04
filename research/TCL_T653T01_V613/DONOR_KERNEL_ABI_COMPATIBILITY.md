# ABI/KMI: TCL V613 и 8054

Главное препятствие подтверждено CRC, а не только названием ядра.

| Проверка | TCL V613 display/DV modules | 8054 1.0.0/1.0.2 |
|---|---|---|
| ELF machine | AArch64 183 | AArch64 183 |
| основная ветка | 5.15.180-android14-11 | 5.15.189-android13-8 |
| module_layout CRC | b82e8f7b | bc2f56fa |
| mtk_xcalg3pty imports | новый callback API + mtktv-public-if | KDrv_XC_RegisterDVInterface |

У TCL mtk_xcalg3pty среди сравнимых CRC также отличаются kmalloc_caches
(8d7d2f68 / dd84fd96) и kmem_cache_alloc_trace (738e3454 / 8942921e).
Сведения по каждому исследованному модулю: comparison/DONOR_ABI.json.
CRC целевого kernel baseline получены из импортов оригинальных модулей и их exports;
полный Module.symvers/vmlinux не извлекался. Неизвестный провайдер не автоматически отсутствует:
он может находиться в самом ядре.

При CONFIG_MODVERSIONS простое совпадение версии Linux или правка vermagic не делает ABI
совместимым. Обратное тоже верно: одно различие строки релиза ещё не является полным ABI-аудитом.
Здесь есть прямые несовпадения CRC и API, поэтому перенос исследованных DV/PQ .ko как есть
статически несовместим. Принудительная загрузка не выполнялась и не предлагается.

Источники формата: https://docs.kernel.org/kbuild/modules.html,
структуры Android boot: https://source.android.com/docs/core/architecture/partitions/vendor-boot-partitions.
