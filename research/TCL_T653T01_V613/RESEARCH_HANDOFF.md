# Передача исследования TCL V613 → 8054

## Обновление: этап 3

Сначала читать [STAGE3_HDR_CAPABILITY_GATES.md](STAGE3_HDR_CAPABILITY_GATES.md).
Прослежена цепь HWC → MI_DISP → XC chip caps → MHal HDR caps → hashkey API.
DV display и decoder используют IP 0x76, HDR10+ display — 0x2B. Сам API проверен:
…_IP_2 возвращает -10 при неготовом состоянии, …_IP скрывает ошибку как 0.
Фактические результаты на устройстве неизвестны; не назначать причиной отсутствие лицензии.
15 тел функций пяти компонентов совпали между исходными 1.0.0/1.0.2.
Установлен сброс DV level cache через MI_VDEC_DeInit.
Исправлена историческая ошибка: MI18/19/22 → FourCC → IPI4/5/18 → cap2/5/0.
В исторической таблице это группы0/1/0; прежние прямые MI→cap routes недействительны.
Следующий приоритет: происхождение/готовность hashkey state без извлечения ключей,
раздельный результат capabilities и decoder frameinterval query, HDR10+ producer.
Проверять reports/stage3/GATE_CHAIN_AUDIT.json и архив STAGE3_EVIDENCE.zip.

## Обновление: этап 2

Сначала читать [STAGE2_DV_INITIALIZATION_AND_DECODER.md](STAGE2_DV_INITIALIZATION_AND_DECODER.md).
Capstone настроен; выполнено ограниченное дизассемблирование восьми компонентов обеих 8054.
Согласованы все 22 проверяемых DV callback, найден прямой DoVi_Init и отдельный decoder cache.
`rc=0/profiles=0` не исключает раннюю ошибку запроса V4L2 и последующий нулевой кэш.
Следующий приоритет: формирование supported formats VCU, все пути сброса кэша, косвенная
регистрация HDR10+ и HWC capability gate. Нижеследующий план первого этапа сохранён как история.

Срез 2026-12-04. Первый статический проход завершён, вся исходная задача ещё открыта.
Начать с README, DV-аудита и reports/DV_REGISTRATION_EVIDENCE.json.

## Что нельзя повторять как факт

- DOLBY.bin — сплошная заглушка: **опровергнуто** по трём оригиналам с одинаковым SHA.
- В 8054 некому регистрировать DV Interface: **опровергнуто** вызовом из init_module.
- Global ELF function = kernel export: **неверно**. У исходного mtk_xcalg3pty нет EXPORT_SYMBOL.
- Все .ko двух 8054 побитово одинаковы: **неверно**, различается SHA256 у 142 из 177.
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
Матрица по именам — обзор. Path-specific индекс сохраняет 251 donor .ko файлов
(232 уникальных имён); не объединять разные ramdisk/vendor_dlkm версии молча.
COMPATIBLE_STATIC не назначался. Отсутствие имени не является отсутствием функционального эквивалента.

## Безопасность и состояние

ADB, прошивка, AVB, загрузчик, insmod и изменение настроек не использовались.
Заводские/индивидуальные ключи и TEE не исследовались и не публиковались.
Workflow выполняет только проверку отчётов. Проверять PUBLISH_RECEIPT.json для факта публикации/CI;
наличие workflow-файла само по себе не означает успешный запуск.
