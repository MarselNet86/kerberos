"""Interface texts (tech.md §15): the only place for user-facing strings.

Keys from §15 are the mandatory minimum; tasks add their own keys additively.
`t(key, **params)` formats a text; an unknown key is a bug and raises KeyError.
A number takes the Russian form of the word after it: `{n:нода|ноды|нод}` gives
«1 нода», «3 ноды», «5 нод» (`plural`).
"""

from __future__ import annotations

TEXT: dict[str, str] = {
    # §15 mandatory minimum
    "app.tagline": "Защита VPN-серверов на Remnawave и 3x-ui",
    "mode.check": "Проверка: настройки серверов не меняет",
    "mode.fix": "Исправление: план, разрешение, изменения",
    "mode.rollback": "Откат прошлого запуска",
    "panel.found": "Нашёл Remnawave {version} на этом сервере",
    "panel.password": "Пароль (не сохраняется)",
    "panel.token": "API-токен панели",
    # K30: KERBEROS makes its own API token with the admin's login and password
    "panel.admin.hint": (
        "Войдите как администратор панели: KERBEROS создаст себе API-токен и забудет пароль."
    ),
    "panel.admin.login": "Логин администратора панели",
    "panel.admin.token_instead": "У меня есть API-токен: вставить его",
    "panel.admin.disabled": "В панели выключен вход по паролю: вставьте API-токен.",
    "panel.admin.note": (
        "KERBEROS сохранит токен на этом сервере, читать его может только root. "
        "Вход появится в уведомлениях панели, как вход из браузера."
    ),
    "panel.admin.signing_in": "Вхожу в панель и создаю API-токен…",
    "panel.err.admin_login": "Логин или пароль не подходят.",
    "panel.err.token_create": (
        "Панель не дала создать API-токен: {detail}. Создайте токен в панели и вставьте его: "
        "«У меня есть API-токен»."
    ),
    "panel.xui.session.used": "вход по сохранённой сессии до {time}",
    "panel.token.made": "API-токен создан",
    "panel.ok": "Панель подключена: нод {nodes}, хостов {hosts}",
    "nodes.title": "Какие ноды защищать?",
    "access.password": "Введите пароль root для {node}. KERBEROS его не видит и не сохраняет",
    "access.admin_keys": "Чтобы вы не потеряли вход, добавим ваш ключ на ноды",
    "access.no_admin_key": (
        "Своего ключа нет. Создать ключ на сервере панели? Входить на ноды: kerberos ssh <нода>"
    ),
    "report.score": "Защищённость {score} из 100",
    "report.saved": "Отчёт сохранён: {path}",
    "plan.title": "Что исправить",
    "consent.title": "Разрешите изменения",
    "consent.accept": "Разрешаю изменения",
    "fix.self_steal.warning": (
        "KERBEROS выпустит сертификат на ваш домен, поднимет сайт и переключит Reality "
        "на этот домен. Панель перезапустит Xray на ноде: клиенты переподключатся за секунды. "
        "Будут созданы копии хостов с новым SNI, старые хосты выключатся (не удалятся). "
        "Старое имя нода больше не примет: клиенты со старой подпиской подключатся, когда её "
        "обновят."
    ),
    "fix.xui_steal.warning": (
        "KERBEROS выпустит сертификат на ваш домен, поднимет сайт и переключит Reality-инбаунды "
        "3x-ui на этот домен. Ключи и клиенты не меняются. Старое имя сервер больше не "
        "примет: клиенты со старой ссылкой подключатся, когда обновят подписку."
    ),
    "fix.ssh_port.warning": (
        "SSH переедет на порт {port}. Старый порт закроется после проверки нового. "
        "Если у хостера свой фаервол, откройте в нём порт {port}, иначе KERBEROS вернёт "
        "всё через три минуты."
    ),
    "fix.ssh_port.warning.many": (
        "SSH переедет на новые порты: {ports}. Старые порты закроются после проверки новых. "
        "Если у хостера свой фаервол, откройте в нём эти порты, иначе KERBEROS вернёт всё "
        "через три минуты."
    ),
    "fix.key_only.warning": "Вход по паролю выключится. Входить можно будет только ключом.",
    "plan.reserve": "Резервная нода для {node}",
    "plan.reserve.none": "Без резерва",
    "plan.reserve.hint": "Если {node} заблокируют, клиенты сами перейдут на резерв",
    "fix.profile.warning": (
        "Конфиг ноды заменится проверенным конфигом KERBEROS: Reality и Hysteria2 на вашем "
        "домене. Ключи Reality и остальные ваши инбаунды сохранятся."
    ),
    "fix.own_profile.warning": (
        "Нода {node} перейдёт с общего профиля «{shared}» на свой «{profile}». Ключ Reality "
        "сохранится, пользователи тех же сквадов увидят ноду, как раньше. Панель перезапустит "
        "ноду: клиенты переподключатся за секунды. Общий профиль и другие ноды на нём не "
        "меняются."
    ),
    "fix.own_profile.warning.none": (
        "У ноды {node} нет профиля: KERBEROS создаст ей свой «{profile}» с новым ключом "
        "Reality, и панель запустит на ней Xray."
    ),
    "fix.mount.warning": (
        "Нода {node} перезапустится, чтобы увидеть сертификат для Hysteria2. "
        "Клиенты переподключатся за секунды."
    ),
    "apply.rolled_back": "Не применилось, откатил: {reason}",
    # K38: the log under the tasks of S8.
    "log.title": "Журнал",
    "log.begin": "начинаю",
    "log.confirm": "жду подтверждения новым входом",
    "log.done": "✓ готово",
    "log.undo": "откатываю сделанное",
    "log.self_steal.site": "ставлю nginx и сайт, выпускаю сертификат: до пары минут",
    "log.site_ok": "сайт «{name}» и сертификат готовы",
    "log.site_ok.plain": "сайт и сертификат готовы",
    "log.node.letsencrypt_mount": "перезапускаю ноду: Hysteria2 нужен сертификат",
    "log.self_steal.profile": "записываю профиль: Reality на свой сайт",
    "log.self_steal.own_profile": "создаю ноде свой профиль",
    "log.self_steal.squads": "добавляю новые инбаунды в сквады",
    "log.self_steal.node": "включаю новые инбаунды на ноде",
    "log.self_steal.hosts": "копирую хосты на свой домен, старые выключаю",
    "log.xui.reality": "переключаю Reality на свой сайт",
    "log.xui.links_domain": "перевожу ссылки клиентов на домен",
    "log.wait_node": "жду ноду в панели ({attempt} из {total})",
    "log.check_site": "проверка снаружи {ip}:{port} ({attempt} из {total}): {seen}",
    "log.seen.ok": "сертификат и сайт на месте",
    "log.seen.no_tls": "TLS не ответил ({error})",
    "log.seen.other_cert": "сертификат не того домена: {names}",
    "log.seen.no_names": "сертификат без имён",
    "log.seen.no_page": "сертификат свой, сайт не ответил",
    "log.seen.page": "сертификат свой, сайт ответил {status}",
    "apply.rollback_failed": "Не применилось и не откатилось: {reason}. Проверьте вручную",
    "apply.outside": (
        "SSH слушает новый порт {port}. Проверьте вход с вашего компьютера в новом окне "
        "терминала: {command}. KERBEROS работает на этом же сервере и фаервол хостера "
        "отсюда не видит. Без ответа за три минуты всё вернётся само."
    ),
    "apply.outside.keys": "Enter: вошёл, порт оставить    Esc: не вышло, вернуть старый",
    "apply.portal": (
        "Портал включён. Откройте в браузере {link}, войдите (логин {login}) и заведите "
        "второй фактор: портал покажет QR-код для приложения-аутентификатора."
    ),
    "apply.xui_panel": (
        "Панель переехала. Откройте со своего компьютера {link} и войдите в 3x-ui: "
        "KERBEROS работает на этом же сервере и фаервол хостера отсюда не видит."
    ),
    "apply.portal.keys": (
        "Enter: вошёл, оставить    Esc: не вышло, вернуть как было. Без ответа за три "
        "минуты всё вернётся само."
    ),
    "apply.portal.masked": "Ссылка скрыта маскировкой; полностью она в файле {path}",
    "s9.portal": "Вход в панель теперь: {link}",
    "s9.portal.login": "Логин портала: {login}, пароль тот, что вы ввели",
    "s9.xui_panel": "Панель 3x-ui теперь: {link}",
    "report.portal": "Вход в панель: {link}",
    "report.xui_panel": "Панель 3x-ui: {link}",
    "done.title": "Готово",
    "done.rollback": "Откатить командой:",
    # K0: shell, menu, keys
    "app.version": "версия {version}",
    "mode.reports": "Отчёты прошлых запусков",
    "app.soon": "Этот раздел появится в следующей версии KERBEROS",
    "hdr.demo": "демо",
    "hdr.mask": "маскировка",
    "keys.select": "выбор",
    "keys.toggle": "отметить",
    "keys.all": "все",
    "keys.next": "дальше",
    "keys.back": "назад",
    "keys.mask": "маскировка",
    "keys.full_report": "отчёт целиком",
    "keys.help": "помощь",
    "keys.quit": "выход",
    "keys.scroll": "прокрутка",
    "keys.skip": "пропустить",
    "keys.skip_node": "пропустить ноду",
    "keys.space": "Пробел",
    "keys.fix": "исправить",
    "keys.site": "сайт",
    "keys.all_but_port": "все, кроме порта SSH",
    "quit.title": "Выход",
    "quit.confirm": "Выйти из KERBEROS?",
    "quit.confirm_busy": "Идут изменения. Выйти, когда текущее изменение закончится?",
    "quit.yes": "Enter: выйти",
    "quit.no": "Esc: остаться",
    "help.title": "Клавиши",
    "help.body": (
        "↑ ↓        выбор\n"
        "Пробел     отметить\n"
        "a          отметить все\n"
        "Enter      дальше\n"
        "Esc        назад, пока ничего не изменено\n"
        "m          маскировка адресов и доменов\n"
        "s          отчёт целиком\n"
        "?          эта справка\n"
        "q          выход"
    ),
    "help.close": "Любая клавиша: закрыть",
    "help.s6.check": (
        "Пробел     что внутри строки: проблемы области, чем грозит, подробности\n"
        "PgUp PgDn  листать по экрану, Home End: в начало и в конец\n"
        "f          исправить найденное: сразу к плану исправления\n"
        "Esc        назад, без новой проверки"
    ),
    "help.s6": (
        "Пробел     что внутри строки: проблемы области, чем грозит, подробности\n"
        "PgUp PgDn  листать по экрану, Home End: в начало и в конец\n"
        "Enter      к плану исправления\n"
        "Esc        назад, без новой проверки"
    ),
    "help.s7": (
        "Пробел     отметить строку или всю группу\n"
        "→ ←        открыть группу по нодам и свернуть её\n"
        "d          домен для строки «Свой домен»\n"
        "r          резервная нода для неё\n"
        "g          другой сайт-заглушка\n"
        "u          сквады, где пользователи увидят новую ноду\n"
        "e          сети CDN для фильтра\n"
        "p          логин и пароль портала перед панелью\n"
        "a          отметить все, кроме порта SSH и портала; ещё раз: снять"
    ),
    "help.s7.xui": (
        "Пробел     отметить строку или всю группу\n"
        "→ ←        открыть группу и свернуть её\n"
        "d          домен для строки «Свой домен»\n"
        "g          другой сайт-заглушка\n"
        "a          отметить все, кроме порта SSH и панели; ещё раз: снять"
    ),
    # K32: one button
    "start.title": "Исправление",
    "start.score": "Защищённость {score} из 100 · после исправления до {after}",
    "start.found": "Нашёл проблем: {n}. Исправлю сам: {auto}, подскажу, как исправить: {manual}.",
    "start.block.do": "Что сделаю",
    "start.under_minute": "< 1 мин",
    "start.minutes": "~ {n} мин",
    "start.nodes": "нод: {n}",
    "start.domain.ok": "Домен {node}: {domain} ✓ DNS",
    "start.domain.wait": "Домен {node}: ждёт DNS — нужна запись {record}",
    "start.domain.none": "Домен {node}: нет — d ввести (без домена этот пункт пропущу)",
    # K37: the start screen asks the domain itself
    "start.domain.ask": (
        "Свой домен вместо чужого сайта: KERBEROS выпустит сертификат на ваш домен, будет "
        "продлевать его сам и переведёт Reality на этот домен. Снаружи сервер будет "
        "выглядеть как обычный сайт. Нет домена — Esc, этот пункт пропущу."
    ),
    "start.domain.skip": "без своего домена",
    # K44: the reserve server of 3x-ui gets its own domain too
    "xui_reserve.domain.ask": (
        "Свой домен для резервного сервера {address}: KERBEROS выпустит на нём сертификат на "
        "ваш домен, поднимет свой сайт и переведёт Reality резерва на этот домен. Снаружи "
        "резерв будет выглядеть как обычный сайт. Без своего домена резерв KERBEROS не "
        "ставит: Esc — без резерва."
    ),
    "start.domain.blocked": "Свой домен для {node} недоступен: {why}",
    "start.warnings": "⚠ Важно знать: {n} · пробел — показать",
    "start.nothing": "Без вашего ввода исправлять нечего: что сделать вам — в отчёте.",
    "start.button": "Enter — исправить всё",
    "start.keys.go": "исправить всё",
    "start.keys.detail": "подробный план",
    "start.keys.domain": "домен",
    "start.keys.warnings": "важно знать",
    "task.domain": "Свой домен вместо чужого сайта",
    "task.access": "Защита входа на серверы",
    "task.ssh_port": "Новый порт SSH",
    "task.ssh_panel": "SSH только через сервер панели",
    "task.scanners": "Закрою дыры для сканеров",
    "task.panel_login": "Спрячу панель",
    "task.cdn": "Туннель за CDN",
    "task.server": "Настрою конфиг Xray сервера",
    "task.subscription": "Настрою подписку",
    "task.watch": "Наблюдение за блокировками",
    "task.reserve": "Подключу резервный сервер",
    "task.other": "Другие исправления",
    "time.seconds": "{s} с",
    "time.minutes": "{m} мин {s} с",
    "time.running": "идёт {time}",
    "final.score": "Защищённость {before} → {after}",
    "final.took": "Готово за {time}",
    "final.block.done": "✓ Сделано",
    "final.block.todo": "✎ Сделайте вы ({n})",
    "todo.your_domain": "<ваш домен>",
    "todo.domain": (
        "Свой домен для {node}: добавьте у DNS-провайдера запись ниже и запустите KERBEROS снова"
    ),
    "todo.xui_routing": (
        "Российские сайты напрямую, без VPN: в панели «Настройки → Подписка» включите "
        "маршрутизацию и вставьте строку, которую печатает команда ниже"
    ),
    "todo.need_domain": (
        "Свой домен сервера: без него панель и ссылки клиентов остаются на IP. Добавьте у "
        "DNS-провайдера запись ниже и запустите KERBEROS снова"
    ),
    "todo.xui_reserve": (
        "Резервного сервера нет: если IP заблокируют, клиенты останутся без VPN. Поставьте "
        "3x-ui на второй сервер и запустите KERBEROS снова: он добавит его резервом"
    ),
    "todo.admin_key": (
        "Вход по паролю на {node} остался: со своего компьютера добавьте свой ключ на сервер "
        "и запустите KERBEROS снова"
    ),
    "help.start": (
        "Одна кнопка. Enter исправляет всё, что отмечено в «Что сделаю»: в плане это строки, "
        "отмеченные по умолчанию. Esc открывает подробный план, где можно выбрать по одной "
        "мере. d — ввести домен «Своего домена», пробел — предупреждения целиком, s — отчёт."
    ),
    "help.final": (
        "Итог. «Сделано» — задачи со временем, «Сохраните» — новые адреса входа, «Сделайте "
        "вы» — шаги для вас по порядку: строки под шагом можно скопировать как есть. s — отчёт "
        "целиком."
    ),
    "help.s9": (
        "↑ ↓        листать блоки\n"
        "Пробел     что сделано в области, по нодам\n"
        "PgUp PgDn  по экрану, Home End: в начало и в конец"
    ),
    "notice.info": "Инфо",
    "notice.warning": "Внимание",
    "notice.error": "Ошибка",
    "input.hidden": "(символы скрыты)",
    "input.invalid": "Проверьте значение: {reason}",
    "pager.position": "строки {start}–{end} из {total}",
    "risk.high": "высокий",
    "risk.medium": "средний",
    "risk.low": "низкий",
    "risk.info": "инфо",
    "score.before_after": "было {before}, стало {score}",
    "score.was": "было {before}",
    "score.red": "Слабая защита",
    "score.yellow": "Защита есть, но не полная",
    "score.green": "Хорошая защита",
    "error.retry": "Enter: повторить",
    "error.back": "Esc: назад",
    "keys.field": "поле",
    # K1: S2 panel (§7)
    "s2.title": "Панель",
    "panel.searching": "Ищу панель на этом сервере…",
    "panel.choose": "Какая панель на этом сервере?",
    "panel.choose.found": "найдена, версия {version}",
    "panel.choose.none": "не найдена",
    "panel.choose.hint": (
        "С 3x-ui KERBEROS защищает этот сервер: панель и VPN на нём же. Для нескольких "
        "серверов 3x-ui запустите KERBEROS на каждом."
    ),
    "panel.xui.found": "Нашёл 3x-ui {version} на этом сервере",
    "panel.xui.found.unknown": "Нашёл 3x-ui на этом сервере",
    "panel.xui.manual": "Панель 3x-ui по указанному адресу",
    "panel.xui.port": "Панель на порту {port}",
    "panel.xui.not_found": "3x-ui на этом сервере не нашёл. Укажите адрес панели.",
    "panel.xui.url_label": "Адрес панели 3x-ui с секретным путём",
    "panel.xui.url_hint": "Например, http://127.0.0.1:2053/путь/",
    "panel.xui.url_invalid": "нужен адрес вида http://127.0.0.1:2053/путь/",
    "panel.xui.login": "Логин панели 3x-ui",
    "panel.xui.code": "Код двухфакторной проверки",
    "panel.xui.login_hint": (
        "Войдите в панель. Пароль нужен только на время входа. После пяти ошибок 3x-ui "
        "закрывает вход на 15 минут."
    ),
    "panel.xui.err.login": "Неверный логин, пароль или код",
    "panel.xui.err.forbidden": "Панель отклонила запрос: проверьте домен и версию 3x-ui",
    "panel.xui.ip_label": "Публичный IPv4 этого сервера",
    "panel.xui.ip_hint": (
        "На интерфейсах его нет: сервер за NAT. По нему KERBEROS проверяет сервер снаружи."
    ),
    "panel.xui.ip_invalid": "нужен адрес вида 203.0.113.10",
    "panel.xui.loading": "Читаю инбаунды 3x-ui…",
    "panel.xui.ok": "Панель подключена: инбаундов {inbounds}",
    "panel.kind.remnawave": "Remnawave",
    "panel.kind.3x-ui": "3x-ui",
    "panel.not_found": "Remnawave на этом сервере не нашёл. Укажите адрес API панели.",
    "panel.manual": "Панель Remnawave по адресу {api}",
    "panel.api_label": "Адрес API панели",
    "panel.api_hint": "Например, http://127.0.0.1:3000/api",
    "panel.api_invalid": "нужен адрес вида http://127.0.0.1:3000/api",
    "panel.api": "API: {api}",
    "panel.domain": "Домен панели: {domain}",
    "panel.token_hint": (
        "Remnawave пускает программы только по API-токену. Создайте его в панели: "
        "Настройки Remnawave → API токены → «+» (Создать API токен). Панель покажет "
        "токен один раз: скопируйте его сюда."
    ),
    "panel.token_rights.check": (
        "Права: «Полный доступ» или только чтение. Этот список прав можно вставить "
        "в окне создания токена:"
    ),
    "panel.token_rights.fix": (
        "Права: «Полный доступ» или чтение и запись, а у нод чтение и изменение: свой домен "
        "включает на ноде новый инбаунд Hysteria2. Этот список прав можно вставить в окне "
        "создания токена:"
    ),
    "panel.token_saved_note": (
        "KERBEROS сохранит токен на этом сервере, читать его может только root. "
        "В следующий раз вводить его не придётся."
    ),
    "panel.token.stale": "Сохранённый токен панель больше не принимает.",
    "panel.token.used": "Вход по сохранённому API-токену",
    "panel.token.readonly": (
        "Сохранённый токен вводили для «Проверки». Чтобы что-то изменить в панели, "
        "у токена должны быть права на запись."
    ),
    "panel.token.keep": "Оставить сохранённый токен",
    "panel.token.keep.hint": "у него «Полный доступ» или права на запись",
    "panel.token.new": "Войти заново",
    "panel.token.new.hint": "логином и паролем администратора или другим токеном",
    "panel.connecting": "Подключаюсь к панели…",
    "panel.loading": "Читаю ноды, хосты и профили…",
    "panel.err.token": "Токен не подходит",
    "panel.err.forbidden": (
        "У токена нет прав на {kind}: {section}. Создайте токен с этими правами "
        "или с полным доступом."
    ),
    "panel.err.forbidden.other": (
        "Панель отказала в запросе {operation}: создайте токен с полным доступом."
    ),
    "panel.right.read": "чтение",
    "panel.right.write": "запись",
    "panel.section.nodes": "ноды (nodes)",
    "panel.section.hosts": "хосты (hosts)",
    "panel.section.config-profiles": "профили конфигурации (config-profiles)",
    "panel.section.subscription-template": "шаблоны подписки (subscription-template)",
    "panel.section.internal-squads": "внутренние сквады (internal-squads)",
    "panel.section.subscription-settings": "настройки подписки (subscription-settings)",
    "panel.err.server": (
        "Панель отвечает ошибкой {status}. Обычно она перезапускается: подождите минуту "
        "и нажмите Enter."
    ),
    "panel.err.timeout": "Панель не отвечает: {operation}",
    "panel.err.unreachable": (
        "Панель не принимает соединения по адресу {api}. Проверьте, что контейнер "
        "remnawave запущен, и нажмите Enter."
    ),
    "panel.xui.err.unreachable": (
        "Панель не принимает соединения по адресу {api}. Проверьте, что служба x-ui "
        "запущена, и нажмите Enter."
    ),
    "panel.err.unreachable.any": (
        "Панель не принимает соединения по адресу {api}. Проверьте, что она запущена, "
        "и нажмите Enter."
    ),
    "panel.err.no_response": (
        "Панель не ответила на {operation}. Объект мог создаться, "
        "поэтому KERBEROS не повторяет запрос."
    ),
    "panel.err.bad_request": "Панель отклонила запрос {operation}: {detail}",
    "panel.err.bad_response": (
        "Панель ответила не так, как ожидалось ({detail}). KERBEROS остановился до изменений."
    ),
    # K1: S3 nodes
    "s3.title": "Ноды",
    "nodes.col.country": "Страна",
    "nodes.col.name": "Нода",
    "nodes.col.address": "Адрес",
    "nodes.col.status": "Статус",
    "nodes.col.online": "Онлайн",
    "nodes.col.protocols": "Протоколы",
    "nodes.col.role": "Роль",
    "nodes.status.connected": "подключена",
    "nodes.status.offline": "нет связи",
    "nodes.status.disabled": "выключена",
    "nodes.role.main": "основа",
    "nodes.role.reserve": "резерв",
    "nodes.selected": "Отмечено: {n} из {total}",
    "nodes.disabled_hint": "Выключенные в панели ноды видны серыми и не выбираются.",
    "nodes.need_one": "Отметьте хотя бы одну ноду",
    # K2: S4 access to the nodes (§8)
    "access.title": "Доступ к нодам",
    "access.title.local": "Доступ к этому серверу",
    "access.intro": (
        "Чтобы проверить ноды изнутри, KERBEROS поставит на каждую свой агент (один файл) "
        "и ключ, который работает только с этого сервера. Настройки SSH, фаервола и VPN "
        "«Проверка» не меняет."
    ),
    "access.intro.local": (
        "Чтобы проверить этот сервер изнутри, KERBEROS поставит на него свой агент "
        "(один файл) и ключ, который работает только отсюда. Настройки SSH, фаервола и VPN "
        "«Проверка» не меняет."
    ),
    "access.col.node": "Нода",
    "access.col.server": "Сервер",
    "access.col.address": "Адрес",
    "access.col.status": "Доступ",
    "access.col.type": "Тип",
    "access.col.comment": "Комментарий",
    "access.col.fingerprint": "Отпечаток",
    "access.status.ok": "доступ есть",
    "access.status.none": "нет доступа",
    "access.status.denied": "пропущена",
    "access.checking_key": "Проверяю ключ сервера {node}…",
    "access.port_label": "Порт SSH для {node}",
    "access.port_hint": "К порту {port} подключиться не удалось. Укажите порт SSH этой ноды.",
    "access.port_invalid": "нужен номер порта от 1 до 65535",
    "access.skip": "Пропустить ноду",
    # The command stands on a line of its own: a wrap inside it would break a copy.
    "access.hostkey_hint": (
        "Сверить можно в консоли хостера:\nssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub"
    ),
    "access.hostkey_same": (
        "Такой же ключ у {nodes}: так бывает у серверов из одного образа хостера."
    ),
    "access.hostkey_changed": (
        "Ключ сервера {node} изменился. Так бывает после переустановки сервера, но так же "
        "выглядит перехват соединения. Подтверждайте, только если переустанавливали сервер "
        "или меняли ключи."
    ),
    "access.hostkey_old": "Был: {fingerprint}",
    "access.hostkey_new": "Новый ключ: {fingerprint}",
    "access.accept_new": "Подтвердить новый ключ",
    "access.trying_keys": "Пробую войти ключами root сервера панели…",
    "access.installing": "Ставлю агента KERBEROS на {node}…",
    "access.installing_python": "Ставлю python3-minimal на {node}…",
    "access.no_python": "На ноде {node} нет python3. Поставить python3-minimal?",
    "access.install_python": "Поставить python3-minimal",
    "access.verify": "Проверяю вход ключом KERBEROS новым соединением…",
    "access.checking_agent": "Проверяю агента на {node}…",
    "access.updating": "Обновляю агента на {node}…",
    "access.summary": "Доступ есть у {ok} из {total:ноды|нод|нод}",
    "access.summary.local": "Доступ к этому серверу есть",
    "access.summary.local.none": (
        "Доступа к этому серверу нет: KERBEROS проверит его только со стороны панели"
    ),
    "access.panel_only": "Ноды без доступа проверяются только со стороны панели.",
    "access.reason.unreachable": "не отвечает по SSH",
    "access.reason.login": "не удалось войти",
    "access.reason.key_only": "пускает только по ключу",
    "access.key_only.hint": (
        "Ноды с пометкой «пускает только по ключу» не принимают ключ этого сервера, а по паролю "
        "не пускают совсем. Подключитесь к этому серверу с ssh -A, чтобы KERBEROS увидел ваш "
        "ключ, и запустите его снова: он один раз войдёт вашим ключом и поставит свой."
    ),
    "access.key_only.hint.agent": (
        "Ноды с пометкой «пускает только по ключу» не приняли ни ключ этого сервера, ни ключ, "
        "проброшенный через ssh -A. Пробросьте ключ, которым вы сами входите на эти ноды, и "
        "запустите KERBEROS снова."
    ),
    "access.reason.declined": "ключ сервера не подтверждён",
    "access.reason.python": "нет python3",
    "access.reason.verify": "вход ключом KERBEROS не прошёл",
    "access.reason.hostkey": "ключ сервера изменился",
    "access.reason.keygen": "не удалось создать ключ KERBEROS на сервере панели",
    "access.reason.failed": "ошибка установки: {detail}",
    "access.local.installing": "Ставлю агента KERBEROS на этот сервер…",
    "access.admin.local.some": (
        "На этом сервере есть ваши ключи ({n}): вход по паролю можно выключить."
    ),
    "access.admin.local.none": "Ваших ключей на этом сервере нет: вход по паролю останется.",
    "access.reason.local_key": "не нашёл ключ этого сервера /etc/ssh/ssh_host_ed25519_key.pub",
    "access.admin.title": "Ключ администратора",
    "access.admin.mine": "Мои ключи с сервера панели ({n})",
    "access.admin.create": "Создать ключ на сервере панели",
    "access.admin.skip": "Пропустить: вход по паролю на нодах останется",
    "access.admin.choose": "Какие ключи добавить на ноды?",
    "access.admin.later": (
        "Ключи попадут на ноды только после вашего разрешения на экране согласия."
    ),
    "access.answer.admin.mine": "Ключ администратора: ваши ключи ({n}) · k — выбрать заново",
    "access.answer.admin.create": (
        "Ключ администратора: ключ на сервере панели · k — выбрать заново"
    ),
    "access.answer.admin.skip": (
        "Ключ администратора: пропущен, вход по паролю на нодах останется · k — выбрать"
    ),
    "access.answer.whois.yes": "Хостеры нод (whois): узнавать · w — не узнавать",
    "access.answer.whois.no": "Хостеры нод (whois): не узнавать · w — узнавать",
    "access.hostkeys": "Ключи серверов: отметьте свои.",
    "access.hostkeys.selected": "Отмечено {n} из {total}",
    "access.hostkeys.confirm": "подтвердить отмеченные",
    "access.scanning_keys": "Снимаю ключи {n:сервера|серверов|серверов}…",
    "access.col.fingerprint.sha256": "Отпечаток SHA256",
    "keys.admin_key": "ключ администратора",
    "keys.whois": "whois",
    "ssh.unknown_node": "Нода {node} не найдена: сначала дайте KERBEROS доступ к ней",
    "ssh.no_admin_key": (
        "Ключа администратора на сервере панели нет. Его создаёт «Исправление», "
        "если на экране доступа выбрать «Создать ключ на сервере панели»."
    ),
    "ssh.demo": "В демо входа на ноды нет: ноды встроенного парка не настоящие",
    "lock.busy": "KERBEROS уже запущен в другом окне. Дождитесь его завершения.",
    # K3: topics, findings and actions (§10.2)
    "topic.hosting": "Хостинг и AS",
    "topic.sni": "Свой SNI вместо чужого",
    "topic.scanning": "Защита от сканирования",
    "topic.dpi": "DPI",
    "topic.routing": "Умная маршрутизация",
    "topic.reserves": "Резервы",
    "target.panel": "панель",
    "target.fleet": "парк",
    "target.template": "шаблон {name}",
    "target.host": "хост {name}",
    "action.fix": "Исправит KERBEROS",
    "action.manual": "Вручную: {how}",
    "action.explain": "Объяснение: {how}",
    "action.plan": "В плане исправления: {how}",
    "action.passed": "Пройдено",
    "check.fleet.same_asn.title": "Ноды одной страны у одного хостера (AS{asn})",
    "check.fleet.same_asn.threat": "Блокировку по AS хостера получат сразу все такие ноды",
    "check.fleet.same_asn.how": "держите резерв у другого хостера",
    "check.host.ru_hoster.title": "Сеть ноды зарегистрирована в России (AS{asn})",
    "check.host.ru_hoster.threat": (
        "Российский хостер подчиняется российским законам: по запросу выдаст данные "
        "или отключит сервер"
    ),
    "check.host.ru_hoster.how": "перенесите ноду к хостеру не из России",
    "check.fleet.same_24.title": "Ноды в одной или соседних подсетях /24 ({net})",
    "check.fleet.same_24.threat": "Блокировка подсети снимет сразу несколько нод",
    "check.fleet.same_24.how": "разнесите ноды по разным подсетям или хостерам",
    "check.fleet.shared_hostkey.title": "Одинаковый ключ сервера у нескольких нод",
    "check.fleet.shared_hostkey.threat": (
        "Сканеры собирают ключи SSH и по ним связывают ваши серверы между собой"
    ),
    "check.xui.reserve_hostkey.title": "У резервного сервера такой же ключ сервера, как у {with}",
    "check.xui.reserve_hostkey.threat": (
        "Сканеры собирают ключи SSH и по одинаковому ключу находят резерв вместе с основным "
        "сервером: заблокируют оба сразу"
    ),
    "check.xui.reserve_hostkey.how": "KERBEROS перевыпустит ключи сервера на резерве",
    "check.xui.reserve_hostkey.short": "один ключ сервера с резервом",
    "check.fleet.one_zone.title": "Домены трёх и больше нод в одной зоне {zone}",
    "check.fleet.one_zone.threat": (
        "Сертификаты публикуются в открытых журналах, и по общей зоне находят все ноды разом"
    ),
    "check.fleet.one_zone.how": "разнесите домены по разным зонам или возьмите wildcard-сертификат",
    "check.host.ip_check.title": "Блокировку IP нельзя проверить из-за рубежа",
    "check.host.ip_check.threat": "Новый IP может быть уже заблокирован у российских операторов",
    "check.host.ip_check.how": (
        "до ввода нового IP проверьте его из России у нескольких операторов"
    ),
    "check.reality.foreign_sni.title": "Reality маскируется под чужой сайт",
    "check.reality.foreign_sni.threat": (
        "Чужое имя на IP хостинга заметно: такие ноды блокируют за минуты"
    ),
    # K50: the own domain is there, a foreign name is left next to it
    "check.reality.foreign_sni.title.foreign": (
        "В Reality рядом со своим доменом чужое имя: {foreign}"
    ),
    "check.reality.foreign_sni.threat.foreign": (
        "Клиент с чужим именем шлёт чужой SNI на IP хостинга, и такой конфиг режут; 3x-ui ещё и "
        "выдаёт это имя части новых ссылок"
    ),
    "check.reality.foreign_sni.how.foreign": "KERBEROS уберёт чужие имена, свой домен останется",
    "check.reality.foreign_sni.manual.foreign": (
        "уберите {foreign} из имён Reality в общем профиле: KERBEROS общий профиль не меняет"
    ),
    # K53: Reality on the panel's domain or on a name with a telling word
    "check.reality.panel_domain.title": "Reality на имени, которое выдаёт сервер: {names}",
    "check.reality.panel_domain.threat": (
        "Это имя видно в каждом подключении: домен панели или слово вроде vpn и panel выдают "
        "сервер, а заблокируют домен панели — пропадёт и вход в панель"
    ),
    "check.reality.panel_domain.how": (
        "KERBEROS переведёт Reality на новый домен со своим сайтом и сертификатом, старое имя "
        "уйдёт сразу"
    ),
    "check.reality.panel_domain.manual": (
        "переведите Reality на другой домен: не домен панели и без слов вроде vpn и panel в "
        "начале имени; резерв KERBEROS переведёт сам, если добавить его из KERBEROS"
    ),
    "check.xui.reserve_sni.title.foreign": (
        "В Reality резерва рядом со своим доменом чужое имя: {foreign}"
    ),
    "check.xui.reserve_sni.threat.foreign": (
        "3x-ui выдаёт это имя части новых ссылок: чужой SNI на IP хостинга режут"
    ),
    "check.xui.reserve_sni.how.foreign": "KERBEROS уберёт чужие имена, свой домен останется",
    "fix.reality.own_names.label": "Убрать чужие имена из Reality",
    "fix.reality.own_names.short": "без чужих имён в Reality",
    "fix.own_names.warning": (
        "Из Reality уйдут чужие имена ({names}), останется свой домен. Клиенты, у которых в "
        "ссылке чужое имя, подключатся, когда обновят подписку."
    ),
    "check.xui.reserve_sni.title": "Reality резервного сервера маскируется под чужой сайт",
    "check.xui.reserve_sni.threat": (
        "Чужое имя на IP хостинга заметно: резерв заблокируют раньше, чем он понадобится"
    ),
    "check.xui.reserve_sni.how": "KERBEROS переведёт резерв на свой домен с сайтом",
    "check.xui.reserve_sni.manual": (
        "добавьте этот сервер резервом из KERBEROS, чтобы он мог перевести его на свой домен"
    ),
    # K46: Reality of 3x-ui on 443
    "check.xui.reality_port.title": "Reality на порту {port}, а 443 свободен",
    "check.xui.reality_port.threat": (
        "Сайт «Своего домена» браузер ищет на 443 и не находит, а TLS на высокий порт "
        "заметнее, чем на 443"
    ),
    "check.xui.reality_port.how": "KERBEROS переведёт Reality на порт 443",
    "check.xui.reality_port.manual": (
        "добавьте этот сервер резервом из KERBEROS или переведите его Reality на порт 443 в панели"
    ),
    "check.xui.reality_port.short": "Reality не на 443",
    "fix.xui.reality_port.label": "Reality на порт 443",
    "fix.xui.reality_port.short": "Reality на порту 443",
    "fix.xui_port.warning": (
        "Reality {address} переедет на порт 443. Клиенты получат новый порт со следующим "
        "обновлением подписки, до этого старые ссылки на этот сервер не работают. Если у "
        "хостера свой фаервол, откройте в нём порт 443/tcp."
    ),
    "fix.xui_port.warning.reserve": (
        "Резерв {address} переедет на порт 443: Happ получит новый порт со следующим "
        "обновлением подписки, до этого переключаться будет только на основной сервер."
    ),
    "plan.blocked.ufw_active": "включён ufw: откройте в нём 443/tcp и запустите снова",
    "log.xui.reality_port": "перевожу Reality {address} на порт 443",
    "log.check_port": "проверка снаружи {ip}:{port} ({attempt} из {total}): {seen}",
    "log.seen.tls": "TLS ответил",
    # K47, K48: names of the 3x-ui reserve in the subscription and its probe
    "check.xui.sub_names.title": "Резерв в Happ: имена не по стране, email или старая проба",
    "check.xui.sub_names.threat": (
        "В Happ не видно, какой конфиг основной, а какой резерв, в названиях бывает email "
        "клиента, а проба резерва не та, что проверена на парке"
    ),
    "check.xui.sub_names.how": (
        "KERBEROS назовёт конфиги по стране сервера, с её флагом («Нидерланды (Основной)», "
        "«Польша (Резерв)», «🔄 Авто») и поставит пробу резерва: одна попытка, "
        "ожидание 10 с, HEAD"
    ),
    "check.xui.sub_names.manual": (
        "обновите 3x-ui до v3.2 или новее: KERBEROS пишет настройки подписки через её API"
    ),
    "check.xui.sub_names.short": "имена и проба резерва",
    "fix.xui.sub_names.label": "Имена конфигов по стране и проба резерва",
    "fix.xui.sub_names.short": "имена и проба резерва",
    "fix.xui_names.warning": (
        "В Happ конфиги будут называться по стране сервера, с её флагом: «Нидерланды "
        "(Основной)», «Польша (Резерв)», «🔄 Авто»; без whois — «Основной», «Резерв», "
        "«🔄 Авто». Из названий уйдёт email клиента. Клиенты увидят это после обновления "
        "подписки."
    ),
    "names.main": "Основной",
    "names.reserve": "Резерв",
    "names.auto": "🔄 Авто",
    # K49: the name of the routing profile KERBEROS writes for Happ and Incy
    "xui_routing.profile.name": "KERBEROS ROUTING",
    "fix.xui_routing.short_profile": (
        "Подписка идёт через обратный прокси (subURI): полный профиль в заголовке не пройдёт "
        "через nginx, KERBEROS запишет короткий"
    ),
    "fix.xui_routing.short_profile.long": (
        "Полный профиль длиннее 8 КБ: такой заголовок подписки не везде пройдёт, KERBEROS "
        "запишет короткий"
    ),
    "s5.whois.question.xui": (
        "Узнать страну серверов через whois.cymru.com? По ней KERBEROS назовёт конфиги "
        "в Happ: «Нидерланды (Основной)» с флагом страны. Запрос передаст адреса серверов "
        "третьей стороне."
    ),
    "s5.whois.yes.xui": "Да, узнать страну",
    "s5.whois.no.xui": "Нет, без страны в названиях",
    "access.answer.whois.yes.xui": "Страна серверов (whois): узнавать · w — не узнавать",
    "access.answer.whois.no.xui": "Страна серверов (whois): не узнавать · w — узнавать",
    "check.node.no_profile.title": "У ноды нет профиля: через неё никто не подключится",
    "check.node.no_profile.threat": (
        "Профиль ноды удалили в панели: Xray на ней не запущен, пользователи её не видят"
    ),
    "check.probe.no_sni.title": "По IP без имени отдаётся чужой сертификат или нет сайта",
    "check.probe.no_sni.threat": "Любой, кто зайдёт на IP, поймёт, что это не обычный сайт",
    "check.hy2.foreign_masquerade.title": "Hysteria2 маскируется под чужой сайт",
    "check.hy2.foreign_masquerade.threat": "Ответ сервера не совпадает с его IP и сертификатом",
    "check.profile.template.title": "Конфиг ноды отличается от проверенного",
    "check.profile.template.threat": (
        "Reality, Hysteria2, DNS или правила настроены не так, как на проверенном парке"
    ),
    "check.site.same_template.title": "Одинаковые сайты-заглушки на нескольких нодах",
    "check.site.same_template.threat": "По одинаковой странице сканер связывает ноды между собой",
    "check.acme.port80.title": "Сертификат продлевается через порт 80, а порт занят",
    "check.acme.port80.threat": (
        "Продление не пройдёт, сертификат истечёт, и то, что на нём работает, "
        "перестанет открываться"
    ),
    "check.acme.port80.how": (
        "переведите продление на webroot программы, которая держит порт 80, "
        "или остановите её хуком перед продлением; «Свой домен» KERBEROS переводит "
        "такие продления на nginx сам"
    ),
    "check.acme.stop_hook.title": "certbot останавливает nginx перед каждым продлением",
    "check.acme.stop_hook.threat": (
        "Сертификат «Своего домена» продлевается через nginx и не продлится: истечёт через 90 дней"
    ),
    "check.acme.stop_hook.how": (
        "перенесите остановку nginx из /etc/letsencrypt/renewal-hooks/pre или cli.ini в pre_hook "
        "и post_hook только тех сертификатов, которым она нужна"
    ),
    "check.ssh.password.title": "Вход на сервер по паролю",
    "check.ssh.password.threat": (
        "Пароль перебирают тысячи раз в сутки; удачный подбор отдаёт сервер целиком"
    ),
    "check.ssh.port_default.title": "SSH на стандартном порту 22",
    "check.ssh.port_default.threat": "Сканеры находят сервер по порту 22 и начинают перебор",
    "check.ssh.fail2ban.title": "Нет защиты от перебора паролей (fail2ban)",
    "check.ssh.fail2ban.threat": "Перебор паролей SSH ничем не ограничен",
    "check.kernel.mptcp.title": "В ядре включён MPTCP",
    "check.kernel.mptcp.threat": "Уязвимость CVE-2026-98432 даёт удалённый root через MPTCP",
    "check.node_api.public.title": "Порт API ноды открыт всем",
    "check.node_api.public.threat": ("По ответу этого порта сканер узнаёт, что это нода Remnawave"),
    "check.ports.public.title": "Открыты лишние порты: {ports}",
    "check.ports.public.threat": "Голый VLESS или XHTTP опознают по ответу на мусорный запрос",
    "check.cdn.origin_direct.title": "Сервер за CDN отвечает туннелем напрямую по IP",
    "check.cdn.origin_direct.threat": (
        "Прямой запрос к IP выдаёт туннель: CDN больше не прячет сервер"
    ),
    "check.panel.public.title": "Панель открыта на публичном домене без барьера",
    "check.panel.public.threat": "Страницу входа находят сканеры и подбирают пароль",
    "check.panel.public.how": (
        "закройте панель барьером: caddy-security, секретный путь или доступ по VPN; "
        "перед Caddy в Docker по схеме Remnawave портал ставит KERBEROS"
    ),
    # K19: what to do by hand when the fix of a check does not apply on this server
    "check.panel.public.manual": (
        "закройте панель барьером: caddy-security, секретный путь или доступ по VPN"
    ),
    "check.xui.panel_exposed.title": "Панель 3x-ui открыта всем на порту {port}",
    "check.xui.panel_exposed.threat": (
        "Сканеры находят панель по порту и странице входа, а через неё весь сервер"
    ),
    "check.xui.panel_exposed.how": (
        "KERBEROS переносит панель на случайный порт и секретный путь; надёжнее слушать "
        "только 127.0.0.1 и входить через SSH-туннель"
    ),
    "check.xui.panel_exposed.manual": (
        "поставьте панели случайный порт и секретный путь в её настройках; надёжнее слушать "
        "только 127.0.0.1 и входить через SSH-туннель"
    ),
    # K31: the server of 3x-ui on its own domain
    "check.xui.panel_ip.title": "Панель 3x-ui открывается по IP",
    "check.xui.panel_ip.threat": (
        "Сертификат на IP от установщика живёт 6 дней, а панель на голом IP проще найти сканером"
    ),
    "check.xui.panel_ip.how": (
        "дайте панели свой домен, не домен Reality, и сертификат этого домена в настройках "
        "3x-ui (меню x-ui: SSL Certificate Management)"
    ),
    "check.xui.panel_ip.short": "панель 3x-ui по IP",
    "check.xui.ip_only.title": "Ссылки клиентов ведут на IP сервера",
    "check.xui.ip_only.threat": (
        "Заблокируют IP — каждому клиенту нужна новая подписка; с доменом достаточно "
        "сменить A-запись"
    ),
    "check.xui.ip_only.how": (
        "KERBEROS переводит ссылки клиентов на домен сервера; адрес подписки не меняется"
    ),
    "check.xui.ip_only.manual": (
        "в настройках инбаундов укажите адрес для ссылок: свой домен вместо IP (3x-ui v3.4 и "
        "новее; на старой версии — обновите панель)"
    ),
    "check.xui.ip_only.short": "ссылки клиентов на IP",
    "fix.xui.links_domain.label": "Ссылки клиентов на домен {domain}",
    "fix.xui.links_domain.short": "ссылки клиентов на домене",
    "fix.xui.panel_hide.label.domain": (
        "Панель 3x-ui на домен {domain}: новый порт и секретный путь"
    ),
    "fix.xui.panel_hide.label.domain_only": "Панель 3x-ui на домен {domain}",
    "fix.xui.panel_hide.short.domain": "панель на своём домене, новый порт и секретный путь",
    "fix.xui.panel_hide.short.domain_only": "панель на своём домене",
    "fix.xui_domain.warning": (
        "Панель 3x-ui откроется по адресу https://{domain} с сертификатом этого домена, по IP "
        "она больше не откроется. После переключения KERBEROS попросит войти по новой ссылке; "
        "не выйдет — всё вернётся."
    ),
    "fix.xui_links.warning": (
        "Ссылки клиентов перейдут на домен {domain}: клиенты получат их при следующем "
        "обновлении подписки. Адрес самой подписки не меняется."
    ),
    "consent.domain.xui.links": (
        "{domains}: свой сайт и сертификат, Reality-инбаунды и ссылки клиентов на своём домене"
    ),
    "plan.blocked.need_domain": "нужен свой домен сервера: сначала «Свой домен»",
    "error.need_domain": "у сервера нет своего домена",
    "error.xui_settings_old": "3x-ui до v3.2 отдаёт свои секреты вместе с настройками",
    # K33: the subscription of 3x-ui written by KERBEROS
    "check.xui.ping_type.title": "Клиенты Happ меряют задержку прямым пингом до IP сервера",
    "check.xui.ping_type.threat": (
        "Прямые ICMP и TCP на IP сервера выделяются на фоне обычного трафика"
    ),
    "check.xui.ping_type.how": "KERBEROS включает в подписке заголовки Happ и пинг через туннель",
    "check.xui.ping_type.manual": (
        "в 3x-ui «Настройки → Подписка → Happ» включите автоопределение заголовков Happ и "
        "выберите пинг «Через прокси (задержка HEAD)»"
    ),
    "check.xui.ping_type.short": "пинг Happ напрямую до IP",
    "fix.xui.sub_routing.label": "Маршрутизация подписки: российские сайты напрямую",
    "fix.xui.sub_routing.short": "российские сайты напрямую",
    "fix.xui.ping_type.label": "Пинг Happ через туннель (Ping-Type proxy-head)",
    "fix.xui.ping_type.short": "пинг Happ через туннель",
    "fix.xui_routing.warning.own": (
        "Ваш профиль маршрутизации в подписке 3x-ui заменится профилем KERBEROS: российские "
        "сайты и сайты проверки IP напрямую, остальное через сервер, MAX заблокирован. Ваш "
        "профиль сохранится в бэкапе, откат вернёт его."
    ),
    "plan.blocked.xui_routing_off": (
        "нужна маршрутизация подписки: без неё Happ выключил бы маршрутизацию на телефонах"
    ),
    "error.xui_routing_off": (
        "маршрутизация подписки выключена: без неё Happ выключил бы маршрутизацию на телефонах"
    ),
    "error.xui_ping_on": (
        "в 3x-ui включены заголовки Happ: без маршрутизации Happ выключит её на телефонах; "
        "сначала откатите пинг через туннель"
    ),
    "check.xui.panel_tls.title": "Панель 3x-ui открыта без TLS",
    "check.xui.panel_tls.threat": "Логин и пароль к панели идут по сети открытым текстом",
    "check.xui.panel_tls.how": (
        "в настройках 3x-ui укажите сертификат на свой домен панели, не домен Reality (меню "
        "x-ui: SSL Certificate Management)"
    ),
    "check.xui.panel_2fa.title": "Вход в панель 3x-ui без второго фактора",
    "check.xui.panel_2fa.threat": "Подобранный или утёкший пароль сразу открывает панель",
    "check.xui.panel_2fa.how": (
        "включите двухфакторную аутентификацию в настройках панели и отсканируйте QR-код "
        "приложением-аутентификатором"
    ),
    "check.panel_server.ssh.title": "На сервер панели можно войти по паролю",
    "check.panel_server.ssh.threat": "Взлом сервера панели отдаёт управление всеми нодами",
    "check.panel_server.ssh.how": (
        "выключите вход по паролю сами: KERBEROS не меняет доступ к серверу, "
        "на котором вы работаете"
    ),
    "check.client.ping_type.title": "Клиенты меряют задержку прямым пингом до IP ноды",
    "check.client.ping_type.threat": (
        "Прямые ICMP и TCP на IP ноды выделяются на фоне обычного трафика"
    ),
    "check.node.icmp.title": "Нода отвечает на ping",
    "check.node.icmp.threat": "",
    "check.node.icmp.how": (
        "выключать не нужно: важнее тип пинга клиента, а ping нужен для диагностики"
    ),
    "check.xhttp.padding.title": "У XHTTP нет паддинга",
    "check.xhttp.padding.threat": "Размеры запросов складываются в узнаваемую сигнатуру",
    "check.xhttp.padding.manual": "паддинг настроен частично, его правят руками",
    "check.xhttp.uplink_get.title": "XHTTP за CDN отправляет данные методом POST",
    "check.xhttp.uplink_get.threat": "Российские CDN режут POST: наблюдали ответ 405",
    "check.xhttp.post_size.title": (
        "Хост за CDN шлёт данные слишком мелкими частями ({scMaxEachPostBytes} байт)"
    ),
    "check.xhttp.post_size.threat": "",
    "check.xhttp.post_size.how": (
        "запросов к CDN становится в разы больше, они упираются в лимит на соединение; "
        "держите не меньше 10 000"
    ),
    "check.xhttp.extra_outer.title": (
        "Часть настроек XHTTP записана не туда, и Xray их не применяет"
    ),
    "check.xhttp.extra_outer.threat": "Кажется, что настройки работают, а клиент ходит без них",
    "check.xhttp.extra_outer.how": "перенесите параметры sc* внутрь extra",
    "check.host.fingerprint.title": "Хост {host} не маскирует клиента под браузер",
    # K52: Chrome's fingerprint becomes firefox (owner, 04.12)
    "check.host.fingerprint.title.chrome": "Хост {host}: отпечаток chrome",
    "check.host.fingerprint.threat.chrome": (
        "Шаблон chrome чаще других стоит в конфигах прокси, и такие соединения выделяют "
        "первыми; firefox встречается реже"
    ),
    "check.host.fingerprint.short.chrome": "отпечаток chrome",
    "check.host.fingerprint.threat": (
        "Соединение клиента не похоже на браузер, и его проще отличить от обычного трафика"
    ),
    # K34: the fingerprint and the XHTTP padding of 3x-ui inbounds
    "check.xui.fingerprint.title": "Ссылки клиентов не маскируют клиента под браузер: {inbounds}",
    "check.xui.fingerprint.title.chrome": "Отпечаток chrome в ссылках клиентов: {inbounds}",
    "check.xui.fingerprint.threat.chrome": (
        "Шаблон chrome чаще других стоит в конфигах прокси, и такие соединения выделяют "
        "первыми; firefox встречается реже"
    ),
    "check.xui.fingerprint.short.chrome": "отпечаток chrome",
    "check.xui.fingerprint.threat": (
        "Соединение клиента не похоже на браузер, и его проще отличить от обычного трафика"
    ),
    "check.xui.fingerprint.how": (
        "KERBEROS ставит инбаунду отпечаток firefox; клиенты получат его со "
        "следующим обновлением подписки"
    ),
    "check.xui.fingerprint.short": "клиент не похож на браузер",
    "fix.xui.fingerprint.label": "Отпечаток браузера в ссылках клиентов",
    "fix.xui.fingerprint.short": "маскировка клиента под браузер",
    "check.xui.padding.title": "У XHTTP нет своего паддинга: {inbounds}",
    "check.xui.padding.threat": "Размеры запросов складываются в узнаваемую сигнатуру",
    "check.xui.padding.how": (
        "KERBEROS ставит инбаунду свой паддинг; сервер и ссылки клиентов берут его из одного места"
    ),
    "check.xui.padding.manual": (
        "паддинг, настроенный частично, правят в настройках инбаунда; 3x-ui до v3.0 не "
        "передаёт паддинг в ссылки клиентов — сначала обновите панель"
    ),
    "check.xui.padding.short": "нет паддинга XHTTP",
    "fix.xui.padding.label": "Паддинг XHTTP в инбаунде и в ссылках клиентов",
    "fix.xui.padding.short": "паддинг XHTTP",
    # K35: the owner's config on 3x-ui: the Xray template and the JSON subscription
    "check.xui.xray_block.title": "Xray сервера не блокирует частные адреса или торренты",
    "check.xui.xray_block.threat": (
        "Торренты через сервер приносят хостеру жалобы на нарушение авторских прав, а через "
        "частные адреса клиенты дотягиваются до служб самого сервера, панели в том числе"
    ),
    "check.xui.xray_block.how": (
        "KERBEROS добавляет в шаблон Xray блок частных адресов и торрентов"
    ),
    "check.xui.xray_block.manual": (
        "в 3x-ui «Настройки Xray → Маршрутизация» добавьте правила: geoip:private и протокол "
        "bittorrent на выход blocked"
    ),
    "check.xui.xray_block.short": "нет блока торрентов и частных адресов",
    "check.xui.xray_stats.title": (
        "Не видно, сколько российских сайтов и проверок IP идёт через сервер"
    ),
    "check.xui.xray_stats.threat": (
        "Через них приложения узнают адрес сервера, а без счётчиков этого не заметить"
    ),
    "check.xui.xray_stats.how": (
        "KERBEROS добавляет выходы ru и ipcheck со своими правилами и включает счётчики "
        "исходящего трафика"
    ),
    "check.xui.xray_stats.manual": "обновите 3x-ui до v3: в v2 KERBEROS шаблон Xray не пишет",
    "check.xui.xray_stats.short": "не видно российский трафик",
    "fix.xui.xray_template.label": (
        "Конфиг Xray сервера: выходы ru и ipcheck, счётчики, блок торрентов"
    ),
    "fix.xui.xray_template.short": "конфиг Xray сервера",
    "fix.xui_xray.warning": (
        "Панель 3x-ui перезапустит Xray: клиенты переподключатся за секунды. Ваши выходы и "
        "правила останутся, KERBEROS добавит свои."
    ),
    "check.xui.sub_json_ru.title": "JSON-подписка 3x-ui ведёт российские сайты через сервер",
    "check.xui.sub_json_ru.threat": (
        "Российские сайты и приложения видят IP сервера и могут сообщить о нём, "
        "а сами работают медленнее"
    ),
    "check.xui.sub_json_ru.how": (
        "KERBEROS дописывает в правила JSON-подписки полный конфиг KERBEROS: российские сайты "
        "напрямую, DNS через DoH, блок MAX"
    ),
    "check.xui.sub_json_ru.manual": (
        "в 3x-ui «Настройки → Подписка → JSON» добавьте в свой профиль маршрутизации "
        "российские сайты напрямую или уберите его, тогда KERBEROS допишет правила сам"
    ),
    "check.xui.sub_json_ru.short": "JSON-подписка: российские сайты через сервер",
    "fix.xui.sub_json.label": "JSON-подписка: полный конфиг KERBEROS — правила и DNS",
    "check.xui.sub_json_full.title": "Клиенты 3x-ui получают не весь конфиг KERBEROS",
    "check.xui.sub_json_full.threat": (
        "Банки, госсервисы, VK, Ozon и сотни российских сайтов не из короткого списка идут "
        "через сервер и видят его IP, DNS идёт без DoH"
    ),
    "check.xui.sub_json_full.how": (
        "KERBEROS запишет в JSON-подписку и профиль Happ полный конфиг, как у Remnawave: "
        "банки, госсервисы, российские сайты и адреса напрямую, DNS через DoH, MAX "
        "заблокирован. Ваши правила останутся первыми."
    ),
    "check.xui.sub_json_full.manual": (
        "в 3x-ui «Настройки → Подписка → JSON» сделайте правила массивом JSON или очистите их "
        "и запустите KERBEROS снова"
    ),
    "check.xui.sub_json_full.short": "не весь конфиг KERBEROS в подписке",
    "check.xui.sub_json_base.title": "Часть JSON-подписки задаёт сама 3x-ui",
    "check.xui.sub_json_base.threat": "",
    "check.xui.sub_json_base.how": (
        "3x-ui не даёт поменять стратегию доменов, DNS-выход, политику, журнал, локальные "
        "входы и IPv4 у прямого выхода: они вшиты в её шаблон клиента. Правила и DNS — как в "
        "конфиге KERBEROS."
    ),
    "check.xui.sub_json_base.short": "JSON-подписка: основу задаёт 3x-ui",
    "check.xui.reserve_missing.title": "У сервера нет резервного",
    "check.xui.reserve_missing.threat": (
        "Если IP сервера заблокируют, клиенты останутся без VPN, пока вы не раздадите им "
        "новую подписку"
    ),
    "check.xui.reserve_missing.how": (
        "KERBEROS подключает резервный сервер этой панели: клиенты Happ и Incy сами переходят "
        "на него, когда основной не отвечает"
    ),
    "check.xui.reserve_missing.manual": (
        "обновите 3x-ui до v3.7 или новее, поставьте 3x-ui с инбаундом VLESS Reality на второй "
        "сервер и запустите KERBEROS снова: он добавит его узлом"
    ),
    "check.xui.reserve_missing.short": "нет резервного сервера",
    "fix.xui.reserve.label": "Резервный сервер: {reserve}",
    "fix.xui.reserve.short": "резервный сервер",
    "fix.xui_reserve.warning.node": (
        "Резервный сервер станет узлом этой панели: она будет управлять его инбаундами и "
        "клиентами. Откат уберёт подписку и клиентов, а узел оставит: удалить его можно в "
        "3x-ui («Узлы»)."
    ),
    "error.no_reserve_inbound": (
        "панель не увидела на резервном сервере инбаунд VLESS Reality: узел остался в панели"
    ),
    "fix.xui_reserve.warning": (
        "Happ и Incy будут получать подписку JSON-конфигами, среди них — «🔄 Авто»: "
        "переключение на резерв работает, когда выбран он. Другие программы получают ссылки, "
        "как раньше. Клиенты основного сервера появятся и на резервном."
    ),
    "fix.xui.sub_json.short": "JSON-подписка: полный конфиг KERBEROS",
    # K54: the JSON subscription of the reserve for Incy too
    "check.xui.sub_json_incy.title": "Incy не получает «🔄 Авто»: JSON-подписка только для Happ",
    "check.xui.sub_json_incy.threat": (
        "Incy получает голые ссылки без резерва: если основной сервер заблокируют, его "
        "клиенты сами на резерв не перейдут"
    ),
    "check.xui.sub_json_incy.how": (
        "KERBEROS научит 3x-ui узнавать Incy, как Happ: он получит подписку JSON-конфигами "
        "с правилами KERBEROS и «🔄 Авто»"
    ),
    "check.xui.sub_json_incy.manual": (
        "в 3x-ui «Настройки → Подписка → JSON» добавьте Incy в шаблон User-Agent: "
        "(?i)\\b(?:happ|incy)\\b"
    ),
    "check.xui.sub_json_incy.short": "Incy без «🔄 Авто»",
    "fix.xui.sub_json_ua.label": "JSON-подписка и «🔄 Авто» для Incy",
    "fix.xui.sub_json_ua.short": "«🔄 Авто» для Incy",
    "fix.xui_incy.warning": (
        "Incy будет получать подписку JSON-конфигами, как Happ, и в нём появится «🔄 Авто». "
        "Отдельный профиль маршрутизации Incy больше не придёт: правила KERBEROS уже есть в "
        "каждом конфиге. Клиенты увидят это после обновления подписки."
    ),
    "check.dpi.fragment.title": "Фрагментация ClientHello не нужна",
    "check.dpi.fragment.threat": "",
    "check.dpi.fragment.how": "со своим доменом SNI совпадает с IP: резать нечего",
    "check.dpi.mtu.title": "MTU 1280 на сервере не меняем",
    "check.dpi.mtu.threat": "",
    "check.dpi.mtu.how": "MTU настраивают в клиенте, а не на сервере",
    "check.sub.ru_direct.title": "Российские сайты идут через ноду (шаблон {template})",
    "check.sub.ru_direct.threat": ("Сайты в РФ видят IP ноды, а нода копит подозрительный трафик"),
    "check.sub.probe_interval.title": "Клиент проверяет ноды чаще раза в минуту ({seconds} с)",
    "check.sub.probe_interval.threat": "Частые пробы заметны и тратят трафик",
    # K36: the sites checking the IP directly, in KERBEROS's own client routing
    "check.sub.ipcheck.title": (
        "Сайты проверки IP идут через ноду (шаблон {template} старой версии)"
    ),
    "check.sub.ipcheck.threat": (
        "Приложение, которое спрашивает свой IP у такого сайта, узнаёт адрес ноды и может "
        "сообщить о нём"
    ),
    "check.sub.ipcheck.how": ("KERBEROS обновляет свой шаблон: сайты проверки IP идут напрямую"),
    "check.sub.ipcheck.short": "сайты проверки IP через ноду",
    "check.exit.ru_traffic.title": "Через ноду ходят российские сайты ({ruShare})",
    "check.exit.ru_traffic.threat": "Доля российских доменов в трафике ноды выше 1 %",
    "check.exit.ru_traffic.how": (
        "оставьте отмеченной «Подписку» в плане исправления: хосты перейдут на шаблон "
        "KERBEROS, и российские сайты пойдут напрямую"
    ),
    "check.reserve.missing.title": "У ноды нет скрытого резерва",
    "check.reserve.missing.threat": (
        "При блокировке клиенты останутся без связи, пока не обновят подписку"
    ),
    "check.reserve.missing.how": "выберите резервную ноду клавишей r у строки «Свой домен»",
    "check.reserve.same_asn.title": "Основа и резерв у одного хостера (AS{asn})",
    "check.reserve.same_asn.threat": "Блокировка хостера снимет и основу, и резерв",
    "check.reserve.same_asn.how": "держите резерв у другого хостера",
    "check.ssh.open.title": "SSH ноды открыт всему интернету",
    "check.ssh.open.threat": (
        "Сканеры находят SSH, по ключу сервера связывают ваши ноды и круглые сутки подбирают пароли"
    ),
    "check.ssh.open.how": "оставьте SSH только для сервера панели: строка в плане, по выбору",
    "check.ssh.open.short": "SSH открыт всему интернету",
    "check.xui.sub_ru_direct.title": "Подписка 3x-ui ведёт российские сайты через сервер",
    "check.xui.sub_ru_direct.threat": (
        "Российские сайты и приложения видят IP сервера и могут сообщить о нём, "
        "а сами работают медленнее"
    ),
    "check.xui.sub_ru_direct.how": (
        "KERBEROS включает маршрутизацию подписки: российские сайты и сайты проверки IP "
        "напрямую, MAX заблокирован"
    ),
    "check.xui.sub_ru_direct.manual": (
        "в 3x-ui v3: «Настройки → Подписка» включите маршрутизацию и вставьте строку "
        "happ://routing из подробностей; в 3x-ui v2 маршрутизации подписки нет: "
        "обновите панель"
    ),
    "check.xui.sub_ru_direct.short": "российские сайты через сервер",
    "check.xui.sub_ipcheck.title": (
        "Сайты проверки IP идут через сервер (профиль маршрутизации KERBEROS старой версии)"
    ),
    "check.xui.sub_ipcheck.threat": (
        "Приложение, которое спрашивает свой IP у такого сайта, узнаёт адрес сервера и может "
        "сообщить о нём"
    ),
    "check.xui.sub_ipcheck.how": (
        "KERBEROS обновляет свой профиль маршрутизации подписки: сайты проверки IP идут напрямую"
    ),
    "check.xui.sub_ipcheck.manual": (
        "в 3x-ui «Настройки → Подписка» замените профиль маршрутизации строкой happ://routing "
        "из подробностей"
    ),
    "check.xui.sub_ipcheck.short": "сайты проверки IP через сервер",
    "check.node.blocked.title": "Похоже, ноду заблокировали",
    "check.node.blocked.threat": (
        "На основе нет пользователей, а резерв работает, или соединения обрываются "
        "сразу или замирают после первых 16 КБ"
    ),
    "check.node.blocked.how": "замените IP основы у хостера",
    "check.watch.missing.title": "Нет сборщика признаков блокировки",
    "check.watch.missing.threat": "Блокировку видно только по жалобам пользователей",
    # K3: S5 collection and S6 report
    "s5.title": "Проверка",
    "s5.collecting": "Собираю данные: только чтение, ничего не меняю",
    "s5.col.node": "Нода",
    "s5.step.facts": "факты",
    "s5.step.watch": "наблюдение",
    "s5.step.site": "сайт",
    "s5.step.outside": "снаружи",
    "s5.whois.question": (
        "Узнать хостеров (AS) нод через whois.cymru.com? "
        "Запрос передаст адреса нод третьей стороне."
    ),
    "s5.whois.yes": "Да, узнать AS",
    "s5.whois.no": "Нет, без whois",
    "s5.failed": "Сбор данных остановился: {error}",
    "s6.title": "Отчёт проверки",
    "s6.after": " · после исправления: до {score}",
    "s6.fix_hint": "f — перейти к исправлению",
    "s6.none": "Проблем не найдено",
    "s6.details": "Пробел: подробности",
    "s6.end": "Enter: в меню",
    "s6.next": "Enter: к плану исправления",
    "s6.no_access": "Без доступа, проверены только со стороны панели: {nodes}",
    "keys.details": "подробности",
    "keys.menu": "в меню",
    "report.title.check": "KERBEROS: отчёт проверки",
    "report.title.fix": "KERBEROS: отчёт исправления",
    "report.title.rollback": "KERBEROS: отчёт отката",
    "report.title.finalize": "KERBEROS: отчёт финализации",
    "report.head": "Время: {time} · Режим: {mode} · Панель: {panel} {version} · Нод: {nodes}",
    "report.mode.check": "Проверка",
    "report.mode.fix": "Исправление",
    "report.mode.rollback": "Откат",
    "report.mode.finalize": "Финализация",
    "report.score_before_after": "Защищённость: было {before}, стало {after} из 100",
    "report.threat": "Чем грозит: {text}",
    "report.details": "Подробности: {text}",
    "report.passed": "Пройдено проверок: {n}",
    "report.nodes": "Ноды",
    "report.nodes.head": "| Нода | Адрес | Порт SSH | Доступ |",
    "report.rollback": "Откат",
    "report.empty": "Отчётов пока нет: запустите «Проверку» или «Исправление».",
    "reports.title": "Отчёты",
    "reports.item": "{when} · {mode} · защищённость {score} · {nodes}",
    "reports.item.changes": "{when} · {mode} · изменений: {n} · {nodes}",
    "run.when": "{date} {time} UTC",
    # K4: S7 plan, consent, S8 applying, S9 report, rollback
    "fix.access.admin_keys.label": "Добавить ваш ключ администратора",
    "fix.mptcp.guard.label": "Выключить MPTCP, отбрасывать IP-опции",
    "fix.fail2ban.sshd.label": "Защитить SSH от перебора (fail2ban)",
    "fix.node_api.panel_only.label": "Открыть API ноды только панели",
    "fix.ports.drop.label": "Закрыть лишние порты: {ports}",
    "fix.hostkeys.regenerate.label": "Новые ключи сервера",
    "fix.ssh.key_only.label": "Вход только по ключу",
    "fix.ssh.port.label": "Перенести SSH на порт {port}",
    "fix.ssh.panel_only.label": "Оставить SSH только для сервера панели",
    "fix.panel.portal.label": "Портал входа перед панелью",
    "fix.xui.panel_hide.label": "Спрятать панель 3x-ui: новый порт и секретный путь",
    "fix.self_steal.label": "Свой домен {domain}",
    "fix.self_steal.site.label": "Сайт и сертификат на {domain}",
    "fix.node.letsencrypt_mount.label": "Сертификат виден контейнеру ноды",
    "fix.self_steal.profile.label": "Профиль ноды по шаблону KERBEROS на {domain}",
    "fix.self_steal.node.label": "Новый инбаунд включён на ноде",
    "fix.self_steal.squads.label": "Новый инбаунд в сквадах",
    "fix.self_steal.hosts.label": "Копии хостов с SNI {domain}, старые выключены",
    "fix.self_steal.own_profile.label": "Свой профиль ноды «{profile}»",
    "fix.sub.templates.label": "Шаблоны подписки KERBEROS в панели",
    "fix.sub.template.label": "Хосты на шаблон подписки KERBEROS",
    "fix.sub.ping_type.label": "Пинг клиентов через туннель (ping-type)",
    "fix.host.fingerprint.label": "Fingerprint firefox у хоста",
    "fix.reserve.label": "Резерв {reserve}: скрытые хосты с общими тегами",
    # K10: a stub site of its own on every node
    "plan.site": "Сайт для {node}: «{title}», {kind}",
    "plan.site.again": "g: другой сайт",
    "s9.site": "Сайт «{title}» ({kind}), цвета {background} и {accent}",
    "report.site": "Сайт «{title}» ({kind}), цвета {background} и {accent}",
    "s9.renewals": "Продление через nginx: {names}",
    "report.renewals": "Продление через nginx: {names}",
    "site.kind.bakery": "пекарня",
    "site.kind.coffee": "обжарка кофе",
    "site.kind.bikes": "веломастерская",
    "site.kind.photo": "фотостудия",
    "site.kind.translate": "бюро переводов",
    "site.kind.architecture": "архитектурное бюро",
    "site.kind.pottery": "керамическая мастерская",
    "site.kind.tea": "чайная",
    "site.kind.bindery": "переплётная мастерская",
    "site.kind.garden": "ландшафтный дизайн",
    "site.kind.wood": "столярная мастерская",
    "site.kind.music": "музыкальная школа",
    "site.kind.tailor": "ателье",
    "site.kind.yoga": "студия йоги",
    # K8: XHTTP, CDN origin, watch
    "fix.cdn.edge_only.label": "Туннель на origin только через CDN",
    "fix.watch.install.label": "Сборщик признаков блокировки",
    "fix.xhttp.padding.label": "Паддинг XHTTP на сервере и в подписке",
    "fix.xhttp.uplink_get.label": "Загрузка через CDN методом GET",
    "fix.edge_only.warning": (
        "Origin будет пускать к туннелю только подтверждённые сети CDN, прямой запрос получит "
        "ответ несуществующей страницы. Если CDN придёт с новой сети, клиенты через неё не "
        "подключатся, пока сеть не добавят."
    ),
    "fix.portal.warning": (
        "Вход в веб-интерфейс панели переедет на секретную ссылку с отдельным логином, "
        "паролем и вторым фактором. Подписки и запросы к API с токеном работают как раньше. "
        "После переключения KERBEROS попросит войти по новой ссылке; не выйдет — всё вернётся."
    ),
    "fix.xui_hide.warning": (
        "Панель 3x-ui переедет на порт {port} и секретную ссылку, клиенты VPN этого не "
        "заметят. Если у хостера свой фаервол, откройте в нём порт {port}. После "
        "переключения KERBEROS попросит войти по новой ссылке; не выйдет — всё вернётся."
    ),
    "fix.xui_hide.warning.path": (
        "Панель 3x-ui переедет на секретную ссылку, клиенты VPN этого не заметят. После "
        "переключения KERBEROS попросит войти по новой ссылке; не выйдет — всё вернётся."
    ),
    "fix.padding.warning": (
        "Паддинг XHTTP изменится на сервере и в подписке. Клиенты, которые не обновят "
        "подписку, не подключатся через XHTTP, пока не обновят её."
    ),
    "keys.edges": "сети CDN",
    "plan.edges.none": "нужны сети CDN",
    "plan.edges.ok": "сетей CDN: {n} ✓",
    "plan.edges.title": "Откуда CDN ходит на {node}",
    "plan.edges.hint": (
        "Сети /24, с которых шли запросы к пути туннеля (логи nginx). Отметьте сети CDN: "
        "остальным origin ответит как несуществующая страница."
    ),
    "plan.edges.col.net": "Сеть",
    "plan.edges.col.count": "Запросов",
    "plan.edges.empty": (
        "В логах nginx нет запросов к пути туннеля: список сетей CDN составить не из чего."
    ),
    "plan.edges.failed": "Не удалось прочитать логи nginx на ноде: {reason}",
    "plan.edges.confirm": "подтвердить отмеченные",
    "plan.need_edges": "Подтвердите сети CDN (клавиша e) или снимите отметку с фильтра CDN",
    "plan.blocked.realip_enabled": "включён real_ip",
    "error.realip_enabled": "в nginx включён real_ip",
    "error.bad_response": "панель ответила не по схеме",
    "keys.reserve": "резерв",
    "plan.reserve.with": "резерв: {node}",
    "plan.reserve.of": "резерв для {node}",
    "plan.need_reserve": (
        "У пары основа–резерв обе ноды должны переходить на свой домен в этом запуске"
    ),
    "keys.domain": "домен",
    "keys.portal": "логин портала",
    "keys.logged_in": "вошёл",
    "keys.not_logged_in": "не вышло, вернуть",
    "plan.portal.title": "Портал входа перед панелью",
    "plan.portal.hint": (
        "С этим логином и паролем вы будете входить в портал перед панелью. Второй фактор "
        "заведёте при первом входе в браузере."
    ),
    "plan.portal.login": "Логин портала (строчные латинские буквы и цифры, от 3)",
    "plan.portal.password": "Пароль портала (от 8 символов, без пробелов, кавычек, $, # и \\)",
    "plan.portal.repeat": "Пароль ещё раз",
    "plan.portal.bad_login": "Логин: от 3 до 50 строчных латинских букв и цифр",
    "plan.portal.bad_password": (
        "Пароль: от 8 до 128 символов, латиница, цифры и знаки, кроме пробела, кавычек, $, # и \\"
    ),
    "plan.portal.mismatch": "Пароли не совпадают",
    "plan.portal.none": "нужны логин и пароль: p",
    "plan.portal.ok": "логин портала: {login}",
    "plan.need_portal": "У строки портала нет логина и пароля: нажмите p",
    # K37: the reserve server of 3x-ui
    "error.need_reserve": "не выбран резервный сервер",
    "plan.need_xui_reserve": "У строки резерва не выбран резервный сервер: нажмите r",
    "plan.xui_reserve.none": "r: выбрать резервный сервер",
    "plan.xui_reserve.ok": "резерв: {node} · {tag}",
    "plan.group.reserve.desc": (
        "резервный сервер: клиенты сами уйдут на него, если основной заблокируют"
    ),
    "xui_reserve.title": "Резервный сервер",
    "xui_reserve.ask": (
        "Если основной сервер заблокируют, клиенты Happ сами перейдут на резервный. Резерв — "
        "другой сервер с 3x-ui: узел этой панели или сервер, который KERBEROS добавит узлом. "
        "Выберите его или Esc, если резерва нет."
    ),
    "xui_reserve.add": "Добавить резервный сервер…",
    "xui_reserve.add.title": "Резервный сервер станет узлом этой панели",
    "xui_reserve.add.hint": (
        "На резервном сервере должна стоять 3x-ui v3.7 или новее с инбаундом VLESS Reality. "
        "В его панели: Настройки панели → Учетная запись → Новый токен, область доступа "
        "«Синхронизация узла». Панель покажет токен один раз: скопируйте его сюда."
    ),
    "xui_reserve.address": "Адрес панели резервного сервера",
    "xui_reserve.address.hint": "как открываете её в браузере: https://адрес:порт/путь/",
    "xui_reserve.address.invalid": "нужен адрес вида https://203.0.113.20:2053/путь/",
    "xui_reserve.token": "API-токен панели резервного сервера",
    "xui_reserve.token.hint": "KERBEROS передаст его этой панели и забудет",
    "xui_reserve.token.empty": "вставьте токен",
    "plan.xui_reserve.new": "новый резерв: {address}",
    "xui_reserve.option": "{node} · {tag} · порт {port}",
    # K39: the reserve server by its address and root password (§7.6 «Новый сервер»)
    "xui_reserve.server.title": "Резервный сервер станет узлом этой панели",
    "xui_reserve.server.hint": (
        "KERBEROS войдёт на него по SSH, поставит 3x-ui и добавит сервер узлом этой панели. "
        "Нужен сервер на Ubuntu или Debian, куда вы входите как root."
    ),
    "xui_reserve.server.address": "Адрес резервного сервера",
    "xui_reserve.server.address.hint": "IP или домен, например 203.0.113.20",
    "xui_reserve.server.address.invalid": "нужен IP или домен сервера",
    "xui_reserve.server.port": "Порт SSH",
    "xui_reserve.server.have_panel": "У меня уже стоит 3x-ui: адрес панели и токен",
    "xui_reserve.server.old": (
        "На {address} стоит 3x-ui {version}, а KERBEROS нужна v3.9 или новее. Обновите её или "
        "вставьте адрес панели и токен."
    ),
    "xui_reserve.server.no_tls": (
        "Панель 3x-ui на {address} без TLS: токен ушёл бы открытым текстом. Включите "
        "сертификат в её настройках или вставьте адрес панели и токен."
    ),
    "xui_reserve.server.arch": "Для процессора {arch} у KERBEROS нет проверенной сборки 3x-ui.",
    "xui_reserve.server.self": (
        "{address} — это сам этот сервер. Резерв нужен другой: если заблокируют этот, "
        "заблокируют и его."
    ),
    "xui_reserve.server.key": "Ключ сервера {address}: {fingerprint}",
    "xui_reserve.server.key_same": (
        "Такой же ключ у {servers}: так бывает у серверов из одного образа хостера. По "
        "одинаковому ключу сканеры связывают серверы, поэтому KERBEROS перевыпустит ключи "
        "сервера {address}, когда будет ставить резерв."
    ),
    "xui_reserve.server.this": "этого сервера",
    "fix.xui_reserve.warning.hostkeys": (
        "У {address} такой же ключ сервера, как у {servers}: KERBEROS перевыпустит его ключи. "
        "Если вы входили на {address} со своего компьютера, перед входом выполните "
        "ssh-keygen -R {address}."
    ),
    "xui_reserve.server.key_ok": "Ключ мой, продолжить",
    "xui_reserve.server.unreachable": (
        "{address} не отвечает по SSH на порту {port}: проверьте адрес и порт."
    ),
    "xui_reserve.server.failed": "Не вышло подключиться к {address}: {reason}",
    "xui_reserve.server.checking": "Смотрю, что стоит на резервном сервере…",
    "plan.xui_reserve.install": "новый резерв: {address}, KERBEROS поставит 3x-ui",
    "fix.xui_reserve.warning.install": (
        "KERBEROS поставит на {address} панель 3x-ui {version} и добавит сервер узлом этой "
        "панели. Панель резерва будет открыта только этому серверу; её логин и пароль лежат "
        "на резерве в /etc/x-ui/install-result.env. Если подходящего инбаунда там нет, "
        "KERBEROS создаст его сразу на своём домене резерва."
    ),
    "log.xui_install": "ставлю 3x-ui {version} на {address}: до пары минут",
    "log.xui_installed": "3x-ui поставлена, панель резерва на порту {port}",
    "log.hostkeys": "перевыпускаю ключи сервера {address}: такой же ключ у другого сервера",
    "log.hostkeys_done": "новый ключ сервера {address}: {fingerprint}",
    "log.hostkeys_failed": "ключи сервера не перевыпущены, остались прежние: {reason}",
    "log.xui_node_added": "резервный сервер добавлен узлом этой панели",
    "log.xui_inbound_made": "создал на резерве инбаунд {tag}",
    "error.no_access": "нет доступа к резервному серверу: добавьте его снова",
    "error.xui_present": "на резервном сервере уже стоит 3x-ui",
    "error.xui_arch": "для процессора резервного сервера нет проверенной сборки 3x-ui",
    "error.download_failed": "архив 3x-ui не скачался с GitHub",
    "error.sha_mismatch": "файл не совпал с проверенным: его не поставил",
    "error.xui_failed": "панель 3x-ui на резервном сервере не запустилась",
    "error.xui_old": "3x-ui на резервном сервере старше v3.9",
    "error.xui_no_tls": "панель 3x-ui на резервном сервере без TLS",
    "xui_reserve.skip": "без резерва",
    "xui_reserve.none": "Без резерва",
    "plan.domain.label": "Домен для {node}",
    "plan.domain.hint": "A-запись домена должна указывать на {ip}",
    "plan.domain.hint.no_ip": "A-запись домена должна указывать на IP ноды",
    "plan.domain.invalid": "нужен домен вида node.example.com",
    # K53: names Reality must not show in every ClientHello
    "domain.refused.panel": (
        "это домен панели: его видно в каждом подключении, а заблокируют — пропадёт и вход "
        "в панель. Нужно другое имя, например {example}"
    ),
    "domain.refused.word": (
        "в имени есть «{word}»: его видно в каждом подключении, и по нему сервер узнают. "
        "Нужно другое имя, например {example}"
    ),
    "plan.domain.none": "нужен домен",
    "plan.domain.wait": "Ждёт DNS: нужна запись {record}. Проверяю раз в 10 секунд.",
    "plan.renewals": "Продление сертификатов перейдёт на nginx: {names}",
    "plan.domain.waiting": "ждёт DNS",
    "plan.domain.ok": "DNS ✓",
    "plan.need_domain": (
        "У отмеченной строки «Свой домен» нет домена с верной A-записью: нажмите d и введите "
        "домен или снимите отметку"
    ),
    "plan.blocked.node_offline": "нода не подключена к панели",
    "plan.blocked.shared_other": (
        "на общем профиле нода держит ещё {tags}: их KERBEROS не переносит"
    ),
    "plan.blocked.port80_busy": "порт 80 занят не nginx",
    "plan.blocked.acme_standalone": "продление сертификата через порт 80 не перевести на nginx",
    "plan.blocked.certbot_hook": "общий хук certbot останавливает nginx перед продлением",
    "plan.blocked.port443": "порт 443 держит не Xray",
    "fix.xui.reality.label": "Reality-инбаунды 3x-ui на домен {domain}",
    "error.no_reality": "в 3x-ui нет включённого Reality-инбаунда",
    "s9.hosts": (
        "Копий хостов: {created}, выключено старых: {disabled}. Копии стоят в конце списка."
    ),
    "error.port80_busy": "порт 80 занят не nginx",
    "error.certbot_failed": "сертификат не выпустился",
    "error.acme_check_failed": "nginx не отдал пробный файл для продления сертификатов",
    "error.acme_standalone": "сертификат продлевается через порт 80, и его не перевести на nginx",
    "error.certbot_hook": "общий хук certbot останавливает nginx, сертификат домена не продлится",
    "error.nginx_test_failed": "nginx -t не принял конфиг",
    "error.check_failed": "проверка снаружи не увидела свой домен",
    "error.node_offline": "нода не подключилась к панели после смены профиля",
    "error.host_mismatch": "панель сохранила копию хоста не так, как её отправили",
    "error.node_mismatch": "панель не включила новый инбаунд на ноде",
    "error.profile_in_use": (
        "профиль остался: на нём есть ноды или хосты, которые KERBEROS туда не ставил"
    ),
    "error.hostkey_mismatch": (
        "сервер по-прежнему показывает старый ключ, новых ключей sshd не видит"
    ),
    "error.changed_in_panel": "объект в панели изменён после KERBEROS",
    "error.no_panel": "нет доступа к панели",
    "error.no_snapshot": "нет снимка объекта до изменения",
    "error.gone": "объекта больше нет в панели",
    "rb.diff.intro": "Этот объект в панели изменили после KERBEROS. Различия:",
    "tpl.diff.intro": "Шаблон KERBEROS в панели правили руками. Чем он отличается от проверенного:",
    "tpl.diff.question": "Записать проверенный шаблон поверх ручных правок?",
    "tpl.diff.yes": "Enter: записать проверенный",
    "tpl.diff.no": "Esc: оставить ваш",
    "rb.diff.yes": "Enter: откатить",
    "rb.diff.no": "Esc: оставить как есть",
    "rb.diff.question": "Откатить всё равно? Ручные правки пропадут.",
    "mode.finalize": "Завершить переход на свой домен: убрать старые имена",
    "app.pending": "Есть незавершённое: убрать старое имя у {n:ноды|нод|нод}",
    "fin.title": "Финализация",
    "fin.none": "Завершать пока нечего: сутки ещё не прошли или перехода на свой домен не было.",
    "fin.later": (
        "Рано: старые имена можно убрать после {when}. Сутки клиенты обновляют подписку, "
        "чтобы не потерять подключение."
    ),
    "fin.consent": (
        "Старые имена уйдут из настроек Reality. Клиенты, которые за сутки не обновили "
        "подписку, перестанут подключаться через эти ноды:"
    ),
    "fin.consent.local": (
        "Старые имена уйдут из настроек Reality. Клиентам, у которых в ссылке старое имя, "
        "нужно будет обновить подписку:"
    ),
    "fin.item": "{node}: останется {domain}, уберётся {old}",
    "fin.item.many": "{node}: останется {domain}, уберутся {old}",
    "fin.item.only": "{node}: останется только {domain}",
    "fin.accept": "Убрать старые имена",
    "fin.keys": "Enter: убрать · ↑↓: прокрутить · Esc: в меню",
    "fin.done": "Готово: старые имена убраны у {n:ноды|нод|нод}",
    "fin.failed": (
        "Не получилось у {n:ноды|нод|нод}: {nodes}. Старые имена там остались; KERBEROS "
        "напомнит о них при следующем запуске."
    ),
    "error.port_closed": (
        "новый порт не открылся, похоже, его закрывает фаервол хостера: откройте порт "
        "в панели хостера; KERBEROS вернул старый"
    ),
    "error.port_busy": "этот порт уже занят на ноде",
    "report.ssh_port": "Новый порт SSH: {port}. Входить: {command}",
    "plan.blocked.no_admin_key": "нет ключа администратора: вход по паролю останется",
    "plan.blocked.bridge_network": "нода в сети Docker bridge: правило не сработает",
    "plan.has_warning": "внимание",
    "plan.details.blocked": "Недоступно: {reason}",
    "plan.details.warning": "Внимание: {text}",
    "plan.empty": "Автоматически исправлять нечего. Что сделать вручную, написано в отчёте.",
    "consent.renewals": "{node}: продление сертификатов {names} перейдёт на nginx",
    "consent.keys": "Enter: разрешить · ↑↓: прокрутить · Esc: вернуться к плану",
    "s8.title": "Применение",
    "step.backup": "бэкап",
    "step.apply": "применение",
    "step.check": "проверка",
    "step.confirm": "подтверждение",
    "board.node": "Нода",
    "board.fix": "Исправление",
    "board.legend": "✓ готово · … идёт · ✗ ошибка · ↺ откачено · – не нужно",
    "keys.interrupt": "прервать",
    "apply.interrupt": (
        "Прервать? Текущее изменение KERBEROS доведёт до конца или откатит, новые не начнутся."
    ),
    "apply.interrupt.keys": "Enter: прервать    Esc: продолжить",
    "apply.interrupted": "Прервано: новые изменения не начинались",
    "apply.interrupted.title": "Прервано",
    "s9.hostkey": (
        "Новый ключ сервера: {fingerprint}. Кто входил на него раньше: ssh-keygen -R {address}"
    ),
    "s9.none": "Ничего не изменилось",
    "s9.applied": "Применено: {ok} из {total}.",
    "s9.failed": "Не применилось: {n}.",
    "s9.rollback_failed": "Не откатилось: {n}, проверьте вручную.",
    "state.planned": "в плане",
    "state.applying": "применялось",
    "state.applied": "применено",
    "state.pending_confirm": "ждёт подтверждения",
    "state.confirmed": "применено и подтверждено",
    "state.failed": "не применено",
    "state.rolled_back": "откачено",
    "error.confirm_failed": (
        "новое соединение не подтвердило доступ, прежние настройки возвращены; "
        "запустите «Исправление» ещё раз"
    ),
    "error.recheck_failed": "после изменения проверка не прошла",
    "error.no_admin_key": "нет ключа администратора",
    "error.bridge_network": "нода в сети Docker bridge",
    "error.docker_published": "порт опубликован Docker",
    "error.sshd_test_failed": "sshd -t не принял конфиг",
    "error.apt_failed": "не поставились пакеты",
    "error.mptcp_absent": "в ядре нет MPTCP",
    "error.change_conflict": "файл изменён позже: сначала откатите более позднее изменение",
    "error.command_failed": "команда на ноде не выполнилась",
    "error.no_backup": "на ноде нет бэкапа этого изменения",
    "error.backup_damaged": "бэкап на ноде повреждён",
    "error.timeout": "нода не ответила",
    "error.refused": "нода не принимает соединения",
    "error.unreachable": "нода недоступна",
    "error.auth": "ключ KERBEROS не подошёл",
    "error.hostkey_changed": "ключ сервера изменился",
    "error.failed": "сбой SSH",
    "error.ssh_port": "это порт SSH: KERBEROS его не закрывает, иначе потеряется вход на ноду",
    "error.panel_not_peer": (
        "панель ходит к API ноды не с того адреса, с которого заходит KERBEROS: "
        "правило отрезало бы панель от ноды"
    ),
    "error.rollback_skipped": (
        "не откатывал: более позднее изменение на этой ноде не откатилось, "
        "а это изменение может быть ему нужно"
    ),
    "rb.outside": (
        "SSH снова слушает и старый порт {port}. Проверьте вход с вашего компьютера в новом "
        "окне терминала: {command}. KERBEROS работает на этом же сервере и фаервол хостера "
        "отсюда не видит. Без ответа за три минуты SSH останется на новом порту."
    ),
    "rb.outside.keys": "Enter: вошёл, вернуть старый порт    Esc: не вышло, оставить новый",
    "rb.port_closed": (
        "старый порт SSH не открылся, похоже, его закрывает фаервол хостера: откройте его "
        "в панели хостера и повторите откат; SSH остался на новом порту"
    ),
    "rb.title": "Откат",
    "rb.choose": "Какой запуск откатить?",
    "rb.item": "{when} · {mode} · изменений: {n} · {nodes}",
    "rb.changes": "Что откатить",
    "rb.col.change": "Изменение",
    "rb.col.state": "Состояние",
    "rb.consent": "Откатятся изменения ({n}) в обратном порядке:",
    "rb.accept": "Откатить изменения",
    "rb.keys": "Enter: откатить · ↑↓: прокрутить · Esc: к списку изменений",
    "rb.empty": "Откатывать нечего: нет запусков с действующими изменениями.",
    # K42: every run at once, one panel sign-in (§11.4).
    "rb.all": "Откатить всё: запусков {runs}, изменений {n}",
    "rb.all.consent": (
        "Откатятся запуски ({runs}), от нового к старому, изменения каждого в обратном порядке:"
    ),
    "rb.keys.all": "Enter: откатить · ↑↓: прокрутить · Esc: к списку запусков",
    "rb.all.done": "{when} · {mode}: откачено {ok} из {total}",
    "rb.all.stopped": "Прервано: более старые запуски не откатывались ({n}).",
    "rb.done": "Откачено: {ok} из {total}",
    "rb.failed": "Часть изменений не откатилась. Что проверить руками, написано в отчёте.",
    "rb.packages_kept": "Оставил пакеты: {list}",
    "packages.kept.needed": "{name} — нужен другому изменению KERBEROS, уберётся с его откатом",
    "packages.kept.depends": "{name} — на нём держатся другие пакеты сервера",
    "report.changes": "Изменения",
    "report.change": "- {state} · {node} · {fix}",
    "report.change_error": "  - Причина: {reason}",
    "report.rollback_failed": "не откатилось",
    "report.backups": "Бэкапы на нодах: /var/lib/kerberos/changes/<changeId>/",
    # CLI (§5.3)
    "cli.usage": "Использование: sudo ./kerberos [команда] [флаги]",
    "cli.help": (
        "KERBEROS: защита VPN-серверов на Remnawave и 3x-ui\n"
        "\n"
        "Использование: sudo ./kerberos [команда] [флаги]\n"
        "\n"
        "Команды:\n"
        "  (без команды)      меню: Проверка, Исправление, Откат, Отчёты\n"
        "  check              сразу режим «Проверка»\n"
        "  fix                сразу режим «Исправление»\n"
        "  rollback [runId]   откат запуска или отдельных изменений\n"
        "  report [runId]     показать отчёт; без терминала печатает report.md\n"
        "  finalize [runId]   завершить отложенные шаги self-steal\n"
        "  ssh <нода>         войти на ноду ключом администратора\n"
        "\n"
        "Флаги:\n"
        "  --demo       весь сценарий на встроенном парке, без панели и серверов\n"
        "  --mask       заменить адреса и домены примерами из документации\n"
        "  --panel P    панель без вопроса: remnawave или 3x-ui\n"
        "  --no-color   без цвета (также переменная NO_COLOR)\n"
        "  --help       эта справка\n"
        "  --version    версия\n"
        "\n"
        "Коды выхода: 0 готово; 2 неверные аргументы; 3 нет доступа к панели;\n"
        "4 часть изменений не применилась и откачена; 5 откат не удался, нужна ручная\n"
        "проверка; 130 прервано, незавершённые изменения откачены."
    ),
    "cli.bad_args": "Неверные аргументы: {detail}",
    "cli.unknown_flag": "неизвестный флаг {flag}",
    "cli.bad_panel": "--panel: нужно remnawave или 3x-ui, а не «{value}»",
    "cli.unknown_command": "неизвестная команда {command}",
    "cli.extra_arg": "лишний аргумент {arg}",
    "cli.missing_node": "укажите ноду: kerberos ssh <нода>",
    "cli.no_tty": "Запустите KERBEROS в терминале",
    "cli.version": "KERBEROS {version}",
    "cli.interrupted": "Прервано.",
    "error.rollback_failed": "не откатилось и осталось на месте: нужна ручная проверка",
    "error.internal_error": "внутренняя ошибка KERBEROS",
    "error.portal_custom": "Caddy перед панелью устроен не по схеме Remnawave",
    "error.image_pull_failed": "не скачался образ remnawave/caddy-with-auth",
    "error.caddy_invalid": "Caddy не принял новый Caddyfile",
    "error.compose_invalid": "docker compose не принял изменённый файл",
    "error.compose_failed": "контейнер Caddy не перезапустился",
    "error.portal_check_failed": "после переключения панель не ответила как нужно",
    "error.portal_login_failed": "по новой ссылке войти не вышло",
    "error.xui_setting_failed": "3x-ui не приняла новый порт или путь",
    "error.xui_restart_failed": "веб-сервер 3x-ui не перезапустился",
    "error.bad_params": "неверные параметры",
    "error.forbidden": (
        "панель отказала API-токену в правах: в следующий раз KERBEROS попросит "
        "токен с правами «Исправления»"
    ),
    "fin.reason": "Причина: {reason}.",
    "error.unauthorized": "панель больше не принимает API-токен",
    "error.server_error": "панель ответила ошибкой",
    "error.bad_request": "панель отклонила запрос",
    "error.no_response": "панель не ответила на запрос",
    "error.pair_not_ready": "у одной из нод пары нет копий хостов на своём домене",
    "error.reserve_chain": "нода не может быть резервом и основой одновременно",
    "plan.reserve.is_reserve": "{node} уже резерв для {main}: у резерва не бывает своего резерва",
    "plan.blocked.panel_peer": "панель подключается к ноде не с того адреса, что KERBEROS",
    "plan.blocked.panel_local": "сервер панели — эта же нода: SSH остался бы только для неё самой",
    "error.panel_local": "сервер панели — эта же нода: SSH остался бы только для неё самой",
    "fix.ssh_panel.warning": (
        "SSH на нодах будет пускать только с сервера панели. Входите на ноды через него: "
        "ssh -J root@<сервер панели> root@<нода>, а с самого сервера панели — kerberos ssh "
        "<нода>; консоль хостера тоже работает. Уже открытые сессии не оборвутся."
    ),
    "s9.save.ssh_panel": "{node}: только через сервер панели — {command}",
    # K23: blocks on S6, the plan, consent and S9; the same areas on all four
    "area.domain": "Свой домен",
    "area.access": "Вход на серверы",
    "area.ssh_port": "Новый порт SSH",
    "area.ssh_panel": "SSH через панель",
    "area.scanners": "Дыры для сканеров",
    "area.panel_login": "Вход в панель",
    "area.cdn": "Туннель за CDN",
    "area.server": "Конфиг сервера",
    "area.subscription": "Подписка",
    "area.watch": "Наблюдение",
    "area.reserve": "Резервный сервер",
    "area.other": "Другое",
    "where.nodes": "{n:нода|ноды|нод}",
    "where.more": "и ещё {n}",
    "fix.access.admin_keys.short": "ваш ключ администратора на нодах",
    "fix.ssh.key_only.short": "вход только по ключу",
    "fix.fail2ban.sshd.short": "защита от перебора паролей",
    "fix.hostkeys.regenerate.short": "новые ключи сервера",
    "fix.ssh.port.short": "новый порт SSH",
    "fix.ssh.panel_only.short": "SSH только с сервера панели",
    "fix.mptcp.guard.short": "защита от уязвимости MPTCP",
    "fix.node_api.panel_only.short": "API ноды только для панели",
    "fix.ports.drop.short": "закрытие лишних портов",
    "fix.panel.portal.short": "портал входа перед панелью",
    "fix.xui.panel_hide.short": "новый порт и секретный путь панели",
    "fix.cdn.edge_only.short": "туннель только через сети CDN",
    "fix.xhttp.padding.short": "паддинг XHTTP",
    "fix.xhttp.uplink_get.short": "загрузка через CDN методом GET",
    "fix.sub.template.short": "шаблон подписки KERBEROS у хостов",
    "fix.sub.templates.short": "шаблоны подписки KERBEROS в панели",
    "fix.sub.ping_type.short": "пинг клиентов через туннель",
    "fix.host.fingerprint.short": "маскировка клиента под браузер",
    "fix.watch.install.short": "сборщик признаков блокировки",
    "fix.self_steal.short": "свой домен",
    "fix.self_steal.site.short": "сайт и сертификат",
    "fix.node.letsencrypt_mount.short": "сертификат в контейнере ноды",
    "fix.self_steal.profile.short": "профиль по шаблону KERBEROS",
    "fix.self_steal.node.short": "новый инбаунд на ноде",
    "fix.self_steal.squads.short": "новый инбаунд в сквадах",
    "fix.self_steal.hosts.short": "копии хостов, старые выключены",
    "fix.self_steal.own_profile.short": "свой профиль ноды",
    "fix.xui.reality.short": "Reality на своём домене",
    "fix.reserve.short": "резервная пара",
    "check.fleet.shared_hostkey.short": "один ключ сервера на нодах",
    "check.reality.foreign_sni.short": "Reality прикрыт чужим сайтом",
    "check.xui.reserve_sni.short": "резерв прикрыт чужим сайтом",
    "check.probe.no_sni.short": "чужой сертификат по IP",
    "check.reality.panel_domain.short": "Reality на имени, которое выдаёт сервер",
    "check.node.no_profile.short": "нет профиля",
    "check.hy2.foreign_masquerade.short": "Hysteria2 прикрыт чужим сайтом",
    "check.profile.template.short": "непроверенный конфиг",
    "check.site.same_template.short": "одинаковые сайты-заглушки",
    "check.ssh.password.short": "вход по паролю",
    "check.ssh.port_default.short": "SSH на порту 22",
    "check.ssh.fail2ban.short": "нет защиты от перебора",
    "check.kernel.mptcp.short": "уязвимость MPTCP",
    "check.node_api.public.short": "API ноды открыт всем",
    "check.ports.public.short": "лишние порты",
    "check.cdn.origin_direct.short": "туннель виден напрямую по IP",
    "check.panel.public.short": "панель без барьера",
    "check.xui.panel_exposed.short": "панель 3x-ui открыта всем",
    "check.xui.panel_tls.short": "панель 3x-ui без TLS",
    "check.client.ping_type.short": "пинг напрямую до IP",
    "check.xhttp.padding.short": "нет паддинга XHTTP",
    "check.xhttp.uplink_get.short": "POST через CDN",
    "check.host.fingerprint.short": "клиент не похож на браузер",
    "check.sub.ru_direct.short": "российские сайты через VPN",
    "check.sub.probe_interval.short": "частые проверки нод",
    "check.watch.missing.short": "нет сборщика признаков блокировки",
    "s6.found": "Найдено проблем: {problems}, из них с высоким риском: {high}.",
    "s6.auto": "✓ KERBEROS исправит сам: {auto}",
    "s6.manual": "✎ Вам вручную: {manual}",
    "s6.block.auto": "✓ Исправит KERBEROS",
    "s6.block.auto.note": "проблем: {problems} · областей: {areas}",
    "s6.block.manual": "✎ Сделать вам",
    "s6.block.manual.note": "проблем: {n}",
    "s6.block.info": "i Пояснения",
    "s6.info.row": "Что KERBEROS сознательно не меняет и почему: {n}",
    "plan.block.auto": "KERBEROS сделает сам",
    "plan.block.auto.note": "отмечено {n} из {total}",
    "plan.block.domain": "Свой домен вместо чужого сайта",
    "plan.block.domain.need": "Свой домен вместо чужого сайта: нужен домен и DNS-запись",
    "plan.block.domain.note": "готово {n} из {total}",
    "plan.partial": "{n} из {total}",
    "plan.group.ssh_port.desc": (
        "случайный порт вместо 22; старый закроется только после входа на новый"
    ),
    "plan.group.ssh_panel.desc": (
        "на ноды входить через сервер панели; сканеры SSH ноды больше не видят"
    ),
    "plan.domain.enter": "d: ввести домен",
    "plan.domain.from.last": "домен из прошлого запуска",
    "plan.domain.from.node": "из адреса ноды в панели",
    "plan.domain.from.host": "из адреса хоста «{host}» в панели",
    "plan.domain.found": "Домен {domain} подставлен сам: {where}. d — другой домен",
    "plan.domain.record": "A-запись: {record}",
    "plan.domain.no_reserve": "без резерва",
    "plan.domain.blocked": "недоступно",
    "plan.domain.squads": "u: выбрать сквады",
    "plan.own_profile": "Свой профиль «{profile}» вместо общего «{shared}» (с {nodes})",
    "plan.own_profile.none": "Свой профиль «{profile}»: сейчас у ноды профиля нет",
    "plan.need_squads": (
        "Выберите сквады, где пользователи увидят ноду (клавиша u), или снимите отметку"
    ),
    "plan.squads.title": "Кто увидит {node}",
    "plan.squads.hint": (
        "Ни один сквад не держит инбаунды ноды. Отметьте сквады: их пользователи получат "
        "ноду в подписке. Отмечены те, где есть другие ноды."
    ),
    "plan.squads.col.name": "Сквад",
    "plan.squads.col.members": "Пользователей",
    "plan.squads.confirm": "подтвердить отмеченные",
    "plan.squads.chosen": "сквады: {names}",
    "keys.squads": "сквады",
    "plan.group.details": "{group}: {where} · отмечено {n} из {total}",
    "keys.open_group": "по нодам",
    "keys.close_group": "свернуть",
    "keys.toggle_group": "отметить группу",
    "consent.block.what": "Что изменится",
    "consent.block.what.note": "изменений: {n}",
    "consent.block.warnings": "⚠ Важно знать",
    "consent.domain": "{domains}: свой сайт и сертификат, Reality на своём домене, копии хостов",
    "consent.own_profile": "свой профиль: {profiles}",
    "consent.domain.xui": "{domains}: свой сайт и сертификат, Reality-инбаунды на своём домене",
    "consent.reserve": "резерв {main}: {spare}",
    "consent.backup": "Всё изменённое сохраняется в бэкап и откатывается одной командой.",
    "s9.left.line": (
        "Осталось проблем: {problems} · исправит следующий запуск: {auto} · вручную: {manual}"
    ),
    "s9.block.save": "⚠ Сохраните: новые адреса входа",
    "s9.save.ssh": "{node}: {command}",
    "s9.save.kerberos_ssh": "или с сервера панели: kerberos ssh <нода>",
    "s9.save.hostkeys": (
        "Ключи сервера сменились на {nodes}: перед входом со своего компьютера выполните {command}"
    ),
    "s9.block.failed": "✗ Не применилось",
    "s9.block.done": "✓ Что сделал KERBEROS",
    "s9.block.done.note": "Пробел: подробно по нодам",
    "s9.block.left": "✎ Осталось вам",
    "s9.block.next": "Дальше",
}


# K48: names of countries for the configs of 3x-ui in Happ, by the two-letter code whois
# gives (ISO 3166-1); a code not here is shown as it is.
COUNTRIES = {
    "AE": "ОАЭ", "AL": "Албания", "AM": "Армения", "AR": "Аргентина", "AT": "Австрия",
    "AU": "Австралия", "AZ": "Азербайджан", "BA": "Босния и Герцеговина", "BD": "Бангладеш",
    "BE": "Бельгия", "BG": "Болгария", "BH": "Бахрейн", "BR": "Бразилия", "BY": "Беларусь",
    "CA": "Канада", "CH": "Швейцария", "CL": "Чили", "CN": "Китай", "CO": "Колумбия",
    "CY": "Кипр", "CZ": "Чехия", "DE": "Германия", "DK": "Дания", "EE": "Эстония",
    "EG": "Египет", "ES": "Испания", "FI": "Финляндия", "FR": "Франция",
    "GB": "Великобритания", "GE": "Грузия", "GR": "Греция", "HK": "Гонконг",
    "HR": "Хорватия", "HU": "Венгрия", "ID": "Индонезия", "IE": "Ирландия", "IL": "Израиль",
    "IN": "Индия", "IQ": "Ирак", "IR": "Иран", "IS": "Исландия", "IT": "Италия",
    "JP": "Япония", "KE": "Кения", "KG": "Киргизия", "KR": "Южная Корея", "KZ": "Казахстан",
    "LI": "Лихтенштейн", "LT": "Литва", "LU": "Люксембург", "LV": "Латвия", "MA": "Марокко",
    "MD": "Молдова", "ME": "Черногория", "MK": "Северная Македония", "MN": "Монголия",
    "MT": "Мальта", "MX": "Мексика", "MY": "Малайзия", "NG": "Нигерия", "NL": "Нидерланды",
    "NO": "Норвегия", "NZ": "Новая Зеландия", "PA": "Панама", "PE": "Перу",
    "PH": "Филиппины", "PK": "Пакистан", "PL": "Польша", "PT": "Португалия", "QA": "Катар",
    "RO": "Румыния", "RS": "Сербия", "RU": "Россия", "SA": "Саудовская Аравия",
    "SC": "Сейшелы", "SE": "Швеция", "SG": "Сингапур", "SI": "Словения", "SK": "Словакия",
    "TH": "Таиланд", "TJ": "Таджикистан", "TM": "Туркменистан", "TR": "Турция",
    "TW": "Тайвань", "UA": "Украина", "US": "США", "UY": "Уругвай", "UZ": "Узбекистан",
    "VN": "Вьетнам", "ZA": "ЮАР",
}  # fmt: skip


def country_name(code: str) -> str:
    """The Russian name of a country by its two-letter code; the code itself when unknown."""
    code = (code or "").upper()
    return COUNTRIES.get(code, code)


def plural(n: int, one: str, few: str, many: str) -> str:
    """The form of a Russian word after the number `n`: 1 нода, 3 ноды, 5 нод, 11 нод."""
    n = abs(n)
    if n % 10 == 1 and n % 100 != 11:
        return one
    if 2 <= n % 10 <= 4 and not 12 <= n % 100 <= 14:
        return few
    return many


class _Count(int):
    """A number that formats `{n:нода|ноды|нод}` as the number and the word after it."""

    def __format__(self, spec: str) -> str:
        if "|" not in spec:
            return format(int(self), spec)
        one, few, many = spec.split("|")
        return f"{int(self)} {plural(int(self), one, few, many)}"


def t(key: str, **params: object) -> str:
    """Return the text for `key` with `params` substituted."""
    text = TEXT[key]
    if not params:
        return text
    counted = {k: _Count(v) if type(v) is int else v for k, v in params.items()}
    return text.format(**counted)
