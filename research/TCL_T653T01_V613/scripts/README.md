# Воспроизведение локального статического анализа

Нужны Python 3, Brotli, 7-Zip, erofs-utils dump.erofs и совместимый recursive
extract.erofs (используется только режим listing `-p`; чтение — через dump --cat).
Скрипты предназначены для Windows. На Linux нужен адаптер listing для штатного
erofs-utils или предварительно подготовленное дерево с сохранением путей.
Исследуемые .ko/.so не исполняются и не загружаются.

Параметры передаются из локального окружения; пути к исходным бэкапам не зашиты в скрипты.
Указать отдельный выходной каталог с несколькими гигабайтами свободного места.
Пример для PowerShell, после установки зависимостей в выбранный Python:

```powershell
$Py = 'C:\path\to\python.exe'
$Ota = 'C:\path\to\V8-T653T01-LF1V613'
$V100 = 'C:\path\to\original-1.0.0\super.img'
$V102 = 'C:\path\to\original-1.0.2\super.img'
$Erofs = 'C:\path\to\erofs-tools\extract.erofs.exe'
$SevenZip = 'C:\Program Files\7-Zip\7z.exe'
$Out = 'C:\workspace\tcl-v613-local'

& $Py .\prepare_ota.py --source $Ota --output $Out --erofs-extract $Erofs --sevenzip $SevenZip
& $Py .\salvage_tclconfig.py --source $Ota --output $Out --sevenzip $SevenZip
& $Py .\inspect_boot.py --source $Ota --output $Out
& $Py .\prepare_baselines.py --v100 $V100 --v102 $V102 --erofs-extract $Erofs --output $Out
& $Py .\analyze_components.py --root $Out --compare
```

Для LZ4 vendor ramdisk нужен пакет lz4, совместимый с выбранным Python;
для окружения FreeCAD доступен fallback через установленную lz4.dll.
Для дизассемблирования необязателен пакет capstone, совместимый с Python/архитектурой.
При его отсутствии сохраняются символы и релокации, но полного disassembly не будет.

`salvage_tclconfig.py` НЕ восстанавливает проверенную карту блоков OTA.
Он создаёт только исследовательский sequential EXT4 candidate с явным статусом.
Обычная распаковка не пытается «исправить» нетекстовую transfer.list.

`refresh_exports.py` обновляет индексы с учётом LTO-экспортов; в актуальном ELF parser
это уже учтено, поэтому для нового полного анализа повторный шаг не нужен.
`write_findings.py` формирует отчёт первого прохода именно для проверенного V613/8054
и проверяет основные доказательства; это не универсальный генератор выводов для любого OTA.
Запускать его из дерева исследования, где рядом доступны исходники scripts/ и документы.

Проверка подготовленной публичной копии:

```powershell
& $Py .\verify_reports.py --root 'C:\path\to\public-copy'
```

Hosted workflow выполняет такую проверку отчётов. Оригинальные образы runner не получает.
