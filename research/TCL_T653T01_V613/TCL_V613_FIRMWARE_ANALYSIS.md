# Анализ TCL V613 — первый статический проход

## Подтверждено оригинальными байтами

OTA metadata: `TCL/G08_4K_US/G08:14/UTT2.250416.001/AU02:user/release-keys`, SDK 34,
`V8-T653T01-LF1V613`, security patch 2025-12-05. Метка сборки — 2026-01-04.
Vendor properties: `ro.product.board=tcl9618`, `ro.board.platform=merak`.
DTB: model `MediaTek MT5896`, compatible `mediatek,mt5896`.
Это программные идентификаторы; физический SoC и соответствие MT9653 ими не доказаны.

Ядро: `5.15.180-android14-11`, clang 17.0.2; boot header v4.
В ядре найдены IKCONFIG, MODVERSIONS, CFI_CLANG, LTO_CLANG_FULL и параметры MODULE_SIG.
Наличие параметров подписи не доказывает runtime-политику каждого устройства.

## Извлечение

| Раздел | Способ | Статус |
|---|---|---|
| vendor | Brotli → transfer.list `new` → EROFS | извлечён, SHA256 и inode metadata сохранены |
| vendor_dlkm | Brotli → transfer.list `new` → EXT4 | извлечён |
| tvconfig | EXT4 исходного img | извлечён |
| boot | Android v4, kernel/ramdisk | исследован, config извлечён |
| vendor_boot | Android v4, LZ4 legacy/newc, DT table | ramdisk и DTB извлечены/разобраны |
| dtbo | Android DT table → FDT | все записи разобраны; runtime-выбор неизвестен |
| tclconfig | последовательный Brotli → EXT4 candidate | исследовательская копия; transfer.list нетекстовый |
| system/system_ext/product | только audit transfer.list | восстановление не выполнялось в этом проходе |

Пять читаемых transfer.list содержат только `new`, диапазоны и объём данных проверены.
Нулевые patch.dat сами по себе не использовались как доказательство полного OTA.
Для tclconfig декомпрессия дала 536870912 байт и целый читаемый EXT4 того же размера;
без валидной transfer.list это не доказательство исходного размещения блоков.

Windows EROFS extraction через Cygwin не могла создавать файлы под ограниченным токеном.
Использован read-only dump.erofs --cat с записью stdout через Python.
Различные libcJSON.so/libcjson.so сохранены раздельно, исходные пути — в metadata.
Символьные ссылки не разыменовывались. EXT4 [SYS]/Journal — виртуальный объект 7-Zip,
он исключён из инвентаризации файлов ОС.

## Охват

Донор: 18528 файлов, 251 файлов модулей,
232 уникальных имён модулей,
44 выбранных ELF-библиотек.
Повторы между ramdisk и vendor_dlkm сохранены по полным путям, не объединены при анализе.
Матрица имён — обзор; авторитетны path-specific MODULE_INDEX и MODULE_PATH_DUPLICATES.

Каждый модуль имеет ELF sections, modinfo, импорты, реальные kernel exports,
CRC __versions/__kcrctab, метаданные подписи и релевантные релокации.
Для библиотек собраны DT_NEEDED/SONAME, архитектура и символы.
Полная декомпиляция и разбор каждой ветви инициализации ещё не выполнены.

## Основной вывод

V613 полезна как образец другой реализации HDR/DV, но не как готовый совместимый
комплект .ko для 8054. Найдены существенные ошибки в прежнем объяснении отказа DV;
обещать исправление переносом одного файла оснований нет.
