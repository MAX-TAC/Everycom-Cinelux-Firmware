# TCL V613: исследование HDR10+ и Dolby Vision для 8054

Последний результат: [этап 3 — HDR capability gates](STAGE3_HDR_CAPABILITY_GATES.md).
Display DV/HDR10+ проверяют состояние IP 0x76/0x2B; запуск DV decoder отдельно
проверяет тот же IP 0x76. Найден вариант отказа из-за неготового состояния, поэтому
нулевой флаг не доказывает отсутствие лицензии. Условия подтверждены в обеих 8054,
фактические результаты на устройстве ещё не измерены. Исправлено смешение MI/IPI IDs.

Продолжение: [этап 2 — DV callback, decoder cache и HDR10+](STAGE2_DV_INITIALIZATION_AND_DECODER.md).
Восстановлены все 23 поля DV callback, подтверждено совпадение 22 проверяемых указателей,
найден механизм кэширования нулевых decoder levels. Причина конкретного runtime-отказа ещё открыта.

Дата: 2026-12-04. Статус: **STATIC_TRIAGE_COMPLETE / ROOT_CAUSE_OPEN**.
Ветка: `research/tcl-t653t01-v560-hdr`; материалы относятся к V613.

Главные результаты:

- `DOLBY.bin` одинаков у TCL и обеих 8054; он не является сплошной 01-заглушкой.
- В оригинальном `mtk_xcalg3pty.ko` **init_module вызывает KDrv_XC_RegisterDVInterface**.
- `MApi_DV_Init` — определённая внутри ELF функция; в 8054 она **не EXPORT_SYMBOL**.
- Донор использует другой display/PQ API и несовместимые CRC MODVERSIONS.
- Из 177 модулей 8054 в каждом vendor у 142 различается SHA256 между версиями.

Отчёты: [сводный](TCL_V613_FIRMWARE_ANALYSIS.md), [DV](DOLBY_VISION_COMPONENT_GAP_AUDIT.md),
[HDR10+](HDR10PLUS_COMPONENT_GAP_AUDIT.md), [ABI](DONOR_KERNEL_ABI_COMPATIBILITY.md),
[аппаратные ограничения](HDR_HARDWARE_CAPABILITY_AUDIT.md), [продолжение](RESEARCH_HANDOFF.md).

Полные таблицы путей, хешей, импортов/экспортов и зависимостей: `reports/TECHNICAL_INDEXES.zip`.
Архив содержит только созданные технические отчёты, без прошивок/драйверов/ключей.
Локальные `extracted/`, `case-files/`, `local-images/`, `baselines/` не публикуются.

Полная задача исходного ТЗ ещё не закрыта: требуется глубокий разбор вызовов/PQU/HWC,
а исходная карта блоков tclconfig не подтверждена. Работающий HDR10+/DV не получен.
