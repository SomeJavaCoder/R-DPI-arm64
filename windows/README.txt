R-DPI 0.4.12 • Windows 11 ARM64 • экспериментальный клиент

Для подключения нужен действующий сервер R-DPI и личная ссылка rdpi://.
Поддерживаются v1 (UDP), v2 (UDP или TCP), v3 (TLS поверх TCP).
Конфигурации AmneziaWG, WireGuard и VLESS сюда не подходят.
В комплекте нет личных ключей или настроек сервера.

1. Распакуйте всю папку в свой локальный каталог. Отключите другие VPN.
2. Правой кнопкой на Connect.cmd → Запуск от имени администратора.
3. Вставьте ссылку в запрос Paste rdpi:// link и нажмите Enter. Ввод скрыт.
4. Дождитесь R-DPI started. Оставьте окно открытым.
5. Нажмите Enter для штатного отключения. После смены Wi-Fi подключитесь заново.

При первом подключении Wintun может установить драйвер. Скрипт создаёт
временный адаптер. После подтверждения сессии он назначает адреса IPv4
и IPv6, MTU 1280 и DNS Cloudflare 1.1.1.1 и 1.0.0.1. Он направляет обычный
интернет-трафик в туннель. Более специфичные маршруты, включая маршрут
к серверу и локальную сеть, сохраняют приоритет. Отдельных правил для РФ
и блокировки интернета при потере VPN нет. Windows может использовать
другие DNS. При аварийном закрытии маршрут к серверу может оставаться
до перезагрузки. Передавайте ссылку только доверенному клиенту.
Запуск не меняет постоянную политику PowerShell. Клиент не подписан.

Если за 35 секунд нет ответа, проверьте доступность узлов R-DPI, время
на устройствах и соответствие ссылки серверу. Ошибки выводятся в консоли.
Самотест без подключения и прав администратора из папки клиента
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\Connect.ps1 -SelfTest
.\proto.exe --version

Сборка из архива исходников
Нужны Rust 1.100.1 aarch64-pc-windows-gnullvm, LLVM-MinGW 20261215
с aarch64-w64-mingw32-clang.exe в PATH и Wintun 0.14.1 ARM64.
Из https://www.wintun.net/builds/wintun-0.14.1.zip возьмите
wintun/bin/arm64/wintun.dll и wintun/LICENSE.txt. Сохраните их как
windows/wintun.dll и windows/Wintun-LICENSE.txt. SHA-256 архива
07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51
В PowerShell из каталога Cargo.toml выполните
$env:PATH = "$PWD\windows;$env:PATH"
$env:CARGO_TARGET_AARCH64_PC_WINDOWS_GNULLVM_LINKER = "aarch64-w64-mingw32-clang.exe"
cargo test --release --locked
cargo build --release --locked
Copy-Item target\release\proto.exe windows
Windows-версия предназначена только для клиентского режима c.
Тесты loopback используют локальные сокеты вместо реальных адаптеров.
