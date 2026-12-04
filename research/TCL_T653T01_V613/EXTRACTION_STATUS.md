# Статус подготовки

Обновление этапа 2: Capstone 5.0.6 настроен, выбранные функции обеих 8054
дизассемблированы. Актуальный отчёт — STAGE2_DV_INITIALIZATION_AND_DECODER.md.
Упоминание недоступного дизассемблера ниже относится к первому проходу.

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
