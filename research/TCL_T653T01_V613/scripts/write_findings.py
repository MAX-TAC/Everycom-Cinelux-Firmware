"""Generate bounded public research reports; proprietary binaries stay local."""
import argparse
import csv
import hashlib
import json
from pathlib import Path
import re
import shutil
import sys
import zipfile
from collections import defaultdict
from analyze_components import compare
from elf_static import ELF
from prepare_ota import sha,write_json


def load(path): return json.loads(path.read_text(encoding='utf-8'))


def registration(path,label):
    e=ELF(path.read_bytes());syms=e.symbols()
    funcs=[s for s in syms if s['type']==2 and s['defined'] and s['size'] and s['section']<len(e.sections)]
    records=[]
    for r in e.relocations():
        if not re.search(r'RegisterDVInterface|DOVI_CBRegister|3PTY_CBRegister',r['target']): continue
        f=next((s for s in funcs if s['section']==r['section_index'] and s['value']<=r['address']<s['value']+s['size']),None)
        records.append(dict(section=r['section'],address=hex(r['address']),type=r['type'],target=r['target'],source_function=f['name'] if f else None,is_call=r['type']==283))
    return dict(label=label,sha256=sha(path),elf_machine=e.machine,actual_kernel_exports=e.exports(syms),
        mapi_dv_init=[s for s in funcs if s['name']=='MApi_DV_Init'],relocations=records)


def main():
    ap=argparse.ArgumentParser(description=__doc__);ap.add_argument('--root',type=Path,required=True)
    args=ap.parse_args();root=args.root.resolve();compare(root)
    summaries={'TCL':load(root/'reports/SUMMARY.json')}
    for name in ('8054_1.0.0','8054_1.0.2'):summaries[name]=load(root/'comparison'/name/'SUMMARY.json')
    changed=load(root/'comparison/8054_MODULE_CHANGES.json');abi=load(root/'comparison/DONOR_ABI.json')
    mods=load(root/'reports/MODULE_INDEX.json')
    registrations=[registration(root/'extracted/vendor_dlkm/lib/modules/mtk_xcalg3pty.ko','TCL V613')]
    for label in ('8054_1.0.0','8054_1.0.2'):
        registrations.append(registration(root/'baselines'/label/'extracted/vendor/lib/modules/mtk_xcalg3pty.ko',label))
    write_json(root/'reports/DV_REGISTRATION_EVIDENCE.json',registrations)
    payloads={'TCL':load(root/'reports/DOLBY_PAYLOAD_STATISTICS.json')}
    for name in ('8054_1.0.0','8054_1.0.2'):payloads[name]=load(root/'comparison'/name/'DOLBY_PAYLOAD_STATISTICS.json')
    payloads={k:[x for x in v if x['path'].endswith('/firmware/DOLBY.bin')] for k,v in payloads.items()}
    if len({v[0]['sha256'] for v in payloads.values()})!=1: raise ValueError('DOLBY equivalence no longer valid')
    if not all(any(r['source_function']=='init_module' and r['target']=='KDrv_XC_RegisterDVInterface' and r['is_call'] for r in x['relocations']) for x in registrations[1:]):raise ValueError('Original registration proof missing')
    write_json(root/'reports/DOLBY_FIRMWARE_COMPARISON.json',payloads)
    def doc(name,text): (root/name).write_text(text.strip()+'\n',encoding='utf-8')
    doc('README.md',f'''# TCL V613: исследование HDR10+ и Dolby Vision для 8054

Дата: 2026-12-04. Статус: **STATIC_TRIAGE_COMPLETE / ROOT_CAUSE_OPEN**.
Ветка: `research/tcl-t653t01-v560-hdr`; материалы относятся к V613.

Главные результаты:

- `DOLBY.bin` одинаков у TCL и обеих 8054; он не является сплошной 01-заглушкой.
- В оригинальном `mtk_xcalg3pty.ko` **init_module вызывает KDrv_XC_RegisterDVInterface**.
- `MApi_DV_Init` — определённая внутри ELF функция; в 8054 она **не EXPORT_SYMBOL**.
- Донор использует другой display/PQ API и несовместимые CRC MODVERSIONS.
- Из 177 модулей 8054 в каждом vendor у {len(changed)} различается SHA256 между версиями.

Отчёты: [сводный](TCL_V613_FIRMWARE_ANALYSIS.md), [DV](DOLBY_VISION_COMPONENT_GAP_AUDIT.md),
[HDR10+](HDR10PLUS_COMPONENT_GAP_AUDIT.md), [ABI](DONOR_KERNEL_ABI_COMPATIBILITY.md),
[аппаратные ограничения](HDR_HARDWARE_CAPABILITY_AUDIT.md), [продолжение](RESEARCH_HANDOFF.md).

Полные таблицы путей, хешей, импортов/экспортов и зависимостей: `reports/TECHNICAL_INDEXES.zip`.
Архив содержит только созданные технические отчёты, без прошивок/драйверов/ключей.
Локальные `extracted/`, `case-files/`, `local-images/`, `baselines/` не публикуются.

Полная задача исходного ТЗ ещё не закрыта: требуется глубокий разбор вызовов/PQU/HWC,
а исходная карта блоков tclconfig не подтверждена. Работающий HDR10+/DV не получен.
''')
    doc('TCL_V613_FIRMWARE_ANALYSIS.md',f'''# Анализ TCL V613 — первый статический проход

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

Донор: {summaries['TCL']['files']} файлов, {len(mods)} файлов модулей,
{len({Path(m['path']).name for m in mods})} уникальных имён модулей,
{summaries['TCL']['libraries']} выбранных ELF-библиотек.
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
''')
    doc('DOLBY_VISION_COMPONENT_GAP_AUDIT.md','''# Dolby Vision: проверка отсутствующих компонентов

## Исправления прежних выводов

1. `/vendor/firmware/DOLBY.bin` у TCL, 8054 1.0.0 и 1.0.2:
   18944 байта, SHA256 `906234f43b55adbf430323b314fa6a375bb12b6d4482dcf98440bdc5f4521717`.
   Начальные 703 байта равны 01; 16082 байта не равны 01, встречаются все 256 значений.
   Это **не сплошная заглушка**. Валидность Dolby-конфига/лицензии этим не установлена.
2. В оригинальном mtk_xcalg3pty.ko функция init_module (section .text, 0xb54)
   содержит AArch64 CALL26 (тип 283) на KDrv_XC_RegisterDVInterface по смещению 0xc94.
   Следовательно, утверждение «без kdrv_dolby_vision DV-интерфейс никто не регистрирует» неверно.
3. MApi_DV_Init (0x484, 32 байта в оригинале) определена как global ELF function,
   но **не экспортируется через kernel EXPORT_SYMBOL**. Список глобальных определений nm
   нельзя называть списком kernel exports. Отсутствие внешних импортов не исключает
   вызов через зарегистрированную таблицу callback.

Доказательства для обеих исходных прошивок: reports/DV_REGISTRATION_EVIDENCE.json,
reports/DOLBY_FIRMWARE_COMPARISON.json и полный технический индекс.

## Донорская реализация

В TCL mtk_xcalg3pty.ko публикует KDrv_XC_ALG_3PTY_DOVI_SetCbFunc.
Его init_module вызывает KDrv_XC_ALG_3PTY_CBRegister и KDrv_XC_ALG_3PTY_DOVI_CBRegister;
провайдер — mtktv-public-if.ko. Внутренний MApi_DV_Init определён, но не самостоятельный
экспорт для загрузки в старый видеостек. Имена kdrv_dolby_vision.ko нет в исследованных
деревьях TCL и обеих 8054; это не доказывает отсутствия функционального эквивалента.

У TCL есть libmi3_dv_cfg.so и разделённые libmi3_*_hal.so, mtk-pq/DRM/PQU-модули.
Их отсутствие под теми же именами в 8054 не равно отсутствию всех соответствующих функций:
исходный стек устроен иначе. Копирование списка отличающихся имён не является планом портирования.

## Не установлено

- Полная таблица callback 8054 и результат её регистрации во время загрузки.
- Где и почему DV decoder profiles становятся нулевыми: VCU, MI init, capability policy,
  авторизация или фактическое аппаратное ограничение.
- Связь между output-DV callback и отдельным decoder-profile getter.
- Полная цепь загрузки DOLBY.bin, необходимость каждого payload и версия IDK на активном тракте.
- Лицензионная или аппаратная блокировка. Статусы LICENSE_RESTRICTED/HARDWARE_RESTRICTED
  не назначены без прямого доказательства.

Следующий приоритет: разобрать init_module/callback layout оригинала и сравнить decoder/VCU
инициализацию с донором. Корневая причина остаётся открытой. Никаких изменений устройства не было.
''')
    doc('HDR10PLUS_COMPONENT_GAP_AUDIT.md','''# HDR10+: аудит первого прохода

Подтверждённое историческое наблюдение 8054: HWC объявлял HDR10/HLG, но не HDR10+.
В этом проходе устройство не подключалось, актуальные HdrCapabilities не измерялись.

В оригинальном kdrv_alg.ko есть реальный kernel export
`KDrv_ALG_RegisterHDR10PLUSInterface`, а не только одноимённая строка.
Наличие функции регистрации, wrapper и TMO-кода не доказывает, что interface заполнен
и динамические ST2094-40 metadata проходят от decoder/HDMI до тонмаппинга.

`kdrv_hdr10plus_ref.ko` отсутствует в полностью просмотренных vendor 8054 и
исследованных vendor/vendor_dlkm/vendor_boot TCL. Для TCL это другой стек:
mtk_xcalg, mtk-pq, mtk-srccap, mediatek-drm-tv, mtk-tvpqu и разделённые MI HAL.
Отдельное старое имя .ko не является обязательным для любой версии SDK.

Нужно продолжить:

1. Найти фактическую регистрацию HDR10PLUS callback в оригинале и доноре;
   проверить содержимое таблиц и косвенные вызовы.
2. Разделить HDMI и Android decoder paths и проследить перенос динамических metadata.
3. Найти принятие решения HWC getHdrCapabilities и его входные capability flags.
4. Сопоставить конфигурации HDR/PQ и payload версии с аппаратным трактом.
5. Только затем решить, имеет место отключение конфигом или недостающая реализация.

HDR10+ не включён, компонентный gap пока не закрыт. Публикация HDR-типа сама по себе
не заменяет обработку метаданных. Общий код HDR/PQ не подтверждает работоспособность HDR10+.
''')
    doc('DONOR_KERNEL_ABI_COMPATIBILITY.md','''# ABI/KMI: TCL V613 и 8054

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
''')
    doc('HDR_HARDWARE_CAPABILITY_AUDIT.md','''# Аппаратная поддержка: границы установленного

Донор содержит software identifiers tcl9618/merak и DT model MediaTek MT5896.
Исходный 8054 использует имена mt5873/mt5896 в сборке/драйверах.
Эти строки недостаточны, чтобы признать физические SoC одинаковыми или приравнять
8054 к Pentonic 700. Полный Chip ID, revision и аппаратный capability mask не получены.

Индекс Device Tree и конфигурация ядра извлечены. Наличие узлов eFuse/OTP и соответствующего
драйвера само по себе не устанавливает Dolby/HDR feature gating.
Runtime-значения OTP/eFuse в OTA отсутствуют; донорский runtime overlay selection неизвестен.
Не найдено доказательства непреодолимого аппаратного ограничения или возможности обхода.

Обнаружены firmware pqu_mt5896_2048.elf, pqu_mt5896_e3_2048.elf и pqu_mt5897_2048.elf
в vendor/firmware. Их глубокий разбор и сопоставление активной версии остаются следующей задачей.
Нельзя копировать телевизионный panel tuning на проектор без анализа характеристик панели.

Фактическое распределение операций между hardware, PQU и software пока не восстановлено полностью.
Статус аппаратной реализуемости DV/HDR10+: UNKNOWN, не HARDWARE_RESTRICTED.
''')
    doc('EXTRACTION_STATUS.md','''# Статус подготовки

Проверяемые данные: reports/EXTRACTION.json, reports/TCLCONFIG_SALVAGE.json,
reports/OTA_INVENTORY.json, SHA256SUMS.txt и reports/boot/*.json.

Первый этап извлечён, кроме неподтверждённой карты блоков tclconfig.
Его EXT4 candidate пригоден для анализа конфигов при явном указании происхождения;
не пригоден для прошивки. Исходные OTA и бэкапы не изменялись.

system/system_ext/product не извлекались. Их transfer.list проверены.
Крупные образы не загружались в Actions: runner не имеет локальных исходников,
а право публичного распространения бинарников не установлено.
Actions проверяет созданные отчёты/скрипты; это не повторная распаковка оригинальных образов.
Полная локальная распаковка воспроизводится scripts/prepare_ota.py, prepare_baselines.py,
salvage_tclconfig.py, inspect_boot.py; затем analyze_components.py --compare.

Инструменты: Python 3.11.14 (FreeCAD), Brotli (версия в TOOLS.json), 7-Zip 26.06,
локальный erofs-utils dump/extract (исполняемые файлы не публикуются).
Capstone/LLVM objdump в пригодном локальном окружении не доступны.
Сохранены адреса/размеры функций и релокации; полного дизассемблирования не заявляется.
''')
    doc('RESEARCH_HANDOFF.md',f'''# Передача исследования TCL V613 → 8054

Срез 2026-12-04. Первый статический проход завершён, вся исходная задача ещё открыта.
Начать с README, DV-аудита и reports/DV_REGISTRATION_EVIDENCE.json.

## Что нельзя повторять как факт

- DOLBY.bin — сплошная заглушка: **опровергнуто** по трём оригиналам с одинаковым SHA.
- В 8054 некому регистрировать DV Interface: **опровергнуто** вызовом из init_module.
- Global ELF function = kernel export: **неверно**. У исходного mtk_xcalg3pty нет EXPORT_SYMBOL.
- Все .ko двух 8054 побитово одинаковы: **неверно**, различается SHA256 у {len(changed)} из 177.
- «Отсутствует ровно один компонент», «виновата лицензия», «8054 — Pentonic 700»:
  имеющиеся данные не доказывают эти утверждения.

## Следующая работа

1. Bounded disassembly init_module оригинального mtk_xcalg3pty, затем callback layout,
   привязка MApi_DV_Init/Dm/Composer и обработка return-кодов KDrv_XC_RegisterDVInterface.
2. Сравнить kdrv_xc и новый mtktv-public-if/mtk-pq/mtk_xcalg.
   Разделить регистрацию output callback и отдельную decoder capability цепь.
3. Исследовать три PQU firmware ELF и MI3/C2/HWC код. Декомпрессировать следующие разделы
   только для конкретных неразрешённых DT_NEEDED/VINTF/service зависимостей.
4. HDR10+: найти реального producer/consumer ST2094-40, регистрацию интерфейса и HWC gate.
5. Восстановить/проверить tclconfig.transfer.list из другого доверенного источника.
6. Полный аппаратный gap: actual Chip ID/rev, активные DTBO, OTP checks, PQU protocol и panel.

## Материалы и воспроизведение

Локальные исходники передаются параметрами --source/--v100/--v102; scripts не обращаются к устройству.
Все извлечённые бинарники остаются локально. Public technical archive содержит только результаты.
scripts/refresh_exports.py учитывает анонимные LTO-символы __ksymtab/__kcrctab.
Матрица по именам — обзор. Path-specific индекс сохраняет {len(mods)} donor .ko файлов
({len({Path(m['path']).name for m in mods})} уникальных имён); не объединять разные ramdisk/vendor_dlkm версии молча.
COMPATIBLE_STATIC не назначался. Отсутствие имени не является отсутствием функционального эквивалента.

## Безопасность и состояние

ADB, прошивка, AVB, загрузчик, insmod и изменение настроек не использовались.
Заводские/индивидуальные ключи и TEE не исследовались и не публиковались.
Workflow выполняет только проверку отчётов. Проверять PUBLISH_RECEIPT.json для факта публикации/CI;
наличие workflow-файла само по себе не означает успешный запуск.
''')
    # Export bounded public facts, not raw blobs/strings/license material.
    public=root/'public';public.mkdir(exist_ok=True)
    for f in root.glob('*.md'):shutil.copyfile(f,public/f.name)
    for f in (root/'scripts').iterdir():
        if not f.is_file() or f.suffix not in ('.py','.md'):continue
        target=public/'scripts'/f.name;target.parent.mkdir(exist_ok=True);shutil.copyfile(f,target)
    for rel in ['SHA256SUMS.txt','COMPONENT_COMPATIBILITY_MATRIX.csv','reports/OTA_INVENTORY.json',
        'reports/TOOLS.json','reports/TCLCONFIG_SALVAGE.json','reports/DV_REGISTRATION_EVIDENCE.json',
        'reports/DOLBY_FIRMWARE_COMPARISON.json','reports/SUMMARY.json','reports/MODULE_PATH_DUPLICATES.json',
        'comparison/DONOR_ABI.json','comparison/8054_MODULE_CHANGES.json','comparison/BASELINE_EXTRACTION.json']:
        f=root/rel;target=public/rel;target.parent.mkdir(parents=True,exist_ok=True);shutil.copyfile(f,target)
    zip_path=public/'reports/TECHNICAL_INDEXES.zip'
    with zipfile.ZipFile(zip_path,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=9) as z:
        for label,rep in [('TCL',root/'reports'),('8054_1.0.0',root/'comparison/8054_1.0.0'),('8054_1.0.2',root/'comparison/8054_1.0.2')]:
            for name in ['MODULE_INDEX.json','LIBRARY_INDEX.json','FILE_INVENTORY.tsv','HDR_SYMBOL_DEPENDENCIES.json','DOLBY_PAYLOAD_STATISTICS.json','SUMMARY.json']:
                z.write(rep/name,label+'/'+name)
        z.write(root/'reports/boot/kernel.config','TCL/kernel.config')
        # DT only: model/capability evidence, no original DTB image.
        z.write(root/'reports/boot/dtbo.json','TCL/dtbo.json')
        z.write(root/'reports/boot/vendor_boot.json','TCL/vendor_boot.json')
    manifest=[]
    for f in sorted(public.rglob('*')):
        if f.is_file() and f.relative_to(public).as_posix()!='reports/PUBLIC_MANIFEST.json':
            manifest.append(dict(path=f.relative_to(public).as_posix(),bytes=f.stat().st_size,sha256=sha(f)))
    write_json(public/'reports/PUBLIC_MANIFEST.json',manifest)
    write_json(root/'PUBLIC_FILES.json',manifest)
    print(json.dumps(dict(documents=len(list(public.glob('*.md'))),public_files=len(manifest)+1,archive_bytes=zip_path.stat().st_size,changed_modules=len(changed))),flush=True)


if __name__=='__main__':main()
