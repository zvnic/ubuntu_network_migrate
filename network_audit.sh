#!/bin/bash

# Скрипт полного анализа сетевых настроек Ubuntu сервера
# Автор: Network Admin
# Версия: 1.0

set -euo pipefail

# Цвета для вывода
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

# Глобальные переменные
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUTPUT_DIR="${SCRIPT_DIR}/network_audit_$(date +%Y%m%d_%H%M%S)"
HOSTNAME=$(hostname)
LOG_FILE="${OUTPUT_DIR}/audit.log"

# Функция логирования
log() {
    local level=$1
    shift
    local message="$*"
    local timestamp=$(date '+%Y-%m-%d %H:%M:%S')
    
    case $level in
        "INFO")
            echo -e "${GREEN}[INFO]${NC} ${message}"
            ;;
        "WARN")
            echo -e "${YELLOW}[WARN]${NC} ${message}"
            ;;
        "ERROR")
            echo -e "${RED}[ERROR]${NC} ${message}"
            ;;
        "DEBUG")
            echo -e "${BLUE}[DEBUG]${NC} ${message}"
            ;;
    esac
    
    echo "[$timestamp] [$level] $message" >> "$LOG_FILE"
}

# Проверка прав root
check_root() {
    if [[ $EUID -ne 0 ]]; then
        log "ERROR" "Скрипт должен запускаться с правами root"
        exit 1
    fi
}

# Создание директории для результатов
create_output_dir() {
    mkdir -p "$OUTPUT_DIR"
    log "INFO" "Создана директория для результатов: $OUTPUT_DIR"
}

# Системная информация
collect_system_info() {
    local output_file="${OUTPUT_DIR}/01_system_info.txt"
    log "INFO" "Сбор системной информации..."
    
    {
        echo "=== СИСТЕМНАЯ ИНФОРМАЦИЯ ==="
        echo "Дата анализа: $(date)"
        echo "Hostname: $HOSTNAME"
        echo "OS: $(lsb_release -d | cut -f2)"
        echo "Kernel: $(uname -r)"
        echo "Architecture: $(uname -m)"
        echo "Uptime: $(uptime)"
        echo ""
    } > "$output_file"
}

# Сетевые интерфейсы
collect_interfaces() {
    local output_file="${OUTPUT_DIR}/02_interfaces.txt"
    log "INFO" "Анализ сетевых интерфейсов..."
    
    {
        echo "=== СЕТЕВЫЕ ИНТЕРФЕЙСЫ ==="
        echo ""
        echo "--- ip addr show ---"
        ip addr show
        echo ""
        echo "--- ip link show ---"
        ip link show
        echo ""
        echo "--- ethtool информация ---"
        for iface in $(ip -o link show | awk -F': ' '{print $2}' | grep -v lo); do
            echo "Interface: $iface"
            ethtool "$iface" 2>/dev/null || echo "ethtool недоступен для $iface"
            echo ""
        done
    } > "$output_file"
}

# Маршрутизация
collect_routing() {
    local output_file="${OUTPUT_DIR}/03_routing.txt"
    log "INFO" "Анализ маршрутизации..."
    
    {
        echo "=== МАРШРУТИЗАЦИЯ ==="
        echo ""
        echo "--- Таблица маршрутизации (ip route) ---"
        ip route show table all
        echo ""
        echo "--- Таблица маршрутизации (route -n) ---"
        route -n 2>/dev/null || echo "route command не найдена"
        echo ""
        echo "--- Политики маршрутизации ---"
        ip rule show
        echo ""
        echo "--- Таблицы маршрутизации ---"
        for table in $(cat /etc/iproute2/rt_tables 2>/dev/null | grep -v '^#' | awk '{print $2}'); do
            echo "Table: $table"
            ip route show table "$table" 2>/dev/null || true
            echo ""
        done
    } > "$output_file"
}

# DNS настройки
collect_dns() {
    local output_file="${OUTPUT_DIR}/04_dns.txt"
    log "INFO" "Анализ DNS настроек..."
    
    {
        echo "=== DNS НАСТРОЙКИ ==="
        echo ""
        echo "--- /etc/resolv.conf ---"
        cat /etc/resolv.conf 2>/dev/null || echo "Файл не найден"
        echo ""
        echo "--- systemd-resolve status ---"
        systemd-resolve --status 2>/dev/null || resolvectl status 2>/dev/null || echo "systemd-resolve недоступен"
        echo ""
        echo "--- /etc/hosts ---"
        cat /etc/hosts
        echo ""
        echo "--- /etc/nsswitch.conf (hosts строка) ---"
        grep hosts /etc/nsswitch.conf 2>/dev/null || echo "nsswitch.conf не найден"
    } > "$output_file"
}

# Открытые порты и сервисы
collect_ports() {
    local output_file="${OUTPUT_DIR}/05_ports_services.txt"
    log "INFO" "Анализ открытых портов и сервисов..."
    
    {
        echo "=== ОТКРЫТЫЕ ПОРТЫ И СЕРВИСЫ ==="
        echo ""
        echo "--- Listening ports (netstat) ---"
        netstat -tulpn 2>/dev/null || ss -tulpn
        echo ""
        echo "--- Socket statistics (ss) ---"
        ss -tulpn
        echo ""
        echo "--- Активные соединения ---"
        ss -tupn
        echo ""
        echo "--- Systemctl активные сетевые сервисы ---"
        systemctl list-units --type=service --state=active | grep -E "(network|ssh|http|ftp|dns|dhcp|nfs|samba)"
    } > "$output_file"
}

# Firewall настройки
collect_firewall() {
    local output_file="${OUTPUT_DIR}/06_firewall.txt"
    log "INFO" "Анализ настроек firewall..."
    
    {
        echo "=== FIREWALL НАСТРОЙКИ ==="
        echo ""
        echo "--- UFW Status ---"
        ufw status verbose 2>/dev/null || echo "UFW не установлен/не активен"
        echo ""
        echo "--- iptables rules ---"
        iptables -L -n -v --line-numbers 2>/dev/null || echo "iptables недоступен"
        echo ""
        echo "--- iptables NAT ---"
        iptables -t nat -L -n -v --line-numbers 2>/dev/null || echo "NAT таблица недоступна"
        echo ""
        echo "--- iptables mangle ---"
        iptables -t mangle -L -n -v --line-numbers 2>/dev/null || echo "mangle таблица недоступна"
        echo ""
        echo "--- ip6tables ---"
        ip6tables -L -n -v --line-numbers 2>/dev/null || echo "ip6tables недоступен"
        echo ""
        echo "--- nftables ---"
        nft list ruleset 2>/dev/null || echo "nftables не используется"
    } > "$output_file"
}

# Сетевые конфигурационные файлы
collect_config_files() {
    local output_file="${OUTPUT_DIR}/07_config_files.txt"
    local config_dir="${OUTPUT_DIR}/config_backup"
    log "INFO" "Создание резервных копий конфигурационных файлов..."
    
    mkdir -p "$config_dir"
    
    # Список важных конфигурационных файлов
    local config_files=(
        "/etc/netplan/*.yaml"
        "/etc/network/interfaces"
        "/etc/network/interfaces.d/*"
        "/etc/systemd/network/*"
        "/etc/NetworkManager/NetworkManager.conf"
        "/etc/NetworkManager/system-connections/*"
        "/etc/dhcp/dhclient.conf"
        "/etc/dhcp/dhcpd.conf"
        "/etc/bind/named.conf*"
        "/etc/resolv.conf"
        "/etc/hosts"
        "/etc/hostname"
        "/etc/ssh/sshd_config"
        "/etc/exports"
        "/etc/fstab"
    )
    
    {
        echo "=== КОНФИГУРАЦИОННЫЕ ФАЙЛЫ ==="
        echo ""
    } > "$output_file"
    
    for pattern in "${config_files[@]}"; do
        for file in $pattern; do
            if [[ -f "$file" ]]; then
                echo "--- $file ---" >> "$output_file"
                cat "$file" >> "$output_file" 2>/dev/null || echo "Ошибка чтения $file" >> "$output_file"
                echo "" >> "$output_file"
                
                # Создание резервной копии
                cp "$file" "$config_dir/" 2>/dev/null || log "WARN" "Не удалось скопировать $file"
            fi
        done
    done
}

# Сетевая производительность и статистика
collect_network_stats() {
    local output_file="${OUTPUT_DIR}/08_network_stats.txt"
    log "INFO" "Сбор статистики сети..."
    
    {
        echo "=== СЕТЕВАЯ СТАТИСТИКА ==="
        echo ""
        echo "--- Статистика интерфейсов ---"
        cat /proc/net/dev
        echo ""
        echo "--- ARP таблица ---"
        ip neigh show
        echo ""
        echo "--- Сетевые соединения ---"
        cat /proc/net/sockstat
        echo ""
        echo "--- TCP статистика ---"
        cat /proc/net/snmp | grep Tcp
        echo ""
        echo "--- Bandwidth тестирование (iperf3 если доступен) ---"
        if command -v iperf3 &> /dev/null; then
            iperf3 --version
        else
            echo "iperf3 не установлен"
        fi
    } > "$output_file"
}

# DHCP и статические настройки
collect_dhcp_static() {
    local output_file="${OUTPUT_DIR}/09_dhcp_static.txt"
    log "INFO" "Анализ DHCP и статических настроек..."
    
    {
        echo "=== DHCP И СТАТИЧЕСКИЕ НАСТРОЙКИ ==="
        echo ""
        echo "--- DHCP клиент информация ---"
        for iface in $(ip -o link show | awk -F': ' '{print $2}' | grep -v lo); do
            echo "Interface: $iface"
            dhclient -v "$iface" -T 2>/dev/null | head -20 || echo "DHCP информация недоступна для $iface"
            echo ""
        done
        echo ""
        echo "--- Lease файлы DHCP ---"
        find /var/lib/dhcp* -name "*.lease*" 2>/dev/null | while read lease_file; do
            echo "File: $lease_file"
            cat "$lease_file" 2>/dev/null | tail -50
            echo ""
        done
    } > "$output_file"
}

# Анализ персистентности сетевых настроек
collect_persistence_info() {
    local output_file="${OUTPUT_DIR}/10_persistence_info.txt"
    log "INFO" "Анализ персистентности сетевых настроек..."
    
    {
        echo "=== ПЕРСИСТЕНТНОСТЬ СЕТЕВЫХ НАСТРОЕК ==="
        echo ""
        echo "--- Systemd network services ---"
        systemctl status networking 2>/dev/null || echo "networking.service не найден"
        systemctl status systemd-networkd 2>/dev/null || echo "systemd-networkd не активен"
        systemctl status NetworkManager 2>/dev/null || echo "NetworkManager не активен"
        echo ""
        echo "--- Автозагрузка сетевых сервисов ---"
        systemctl is-enabled networking 2>/dev/null || echo "networking не настроен"
        systemctl is-enabled systemd-networkd 2>/dev/null || echo "systemd-networkd не настроен"
        systemctl is-enabled NetworkManager 2>/dev/null || echo "NetworkManager не настроен"
        echo ""
        echo "--- Systemd network unit файлы ---"
        find /lib/systemd/system/ /etc/systemd/system/ -name "*network*" -o -name "*networking*" 2>/dev/null | head -20
        echo ""
        echo "--- Сетевые юниты systemd ---"
        systemctl list-unit-files | grep -E "(network|dhcp)" || echo "Сетевые юниты не найдены"
        echo ""
        echo "--- ifupdown конфигурация ---"
        if [[ -f /etc/network/interfaces ]]; then
            echo "auto строки в /etc/network/interfaces:"
            grep "^auto\|^allow-hotplug" /etc/network/interfaces 2>/dev/null || echo "auto директивы не найдены"
        fi
        echo ""
        echo "--- Netplan рендеринг ---"
        netplan generate 2>/dev/null || echo "Netplan недоступен"
        echo "Сгенерированные файлы:"
        ls -la /run/systemd/network/ 2>/dev/null || echo "Нет файлов systemd-networkd"
        ls -la /run/NetworkManager/system-connections/ 2>/dev/null || echo "Нет файлов NetworkManager"
        echo ""
        echo "--- systemd-resolved конфигурация ---"
        systemctl status systemd-resolved 2>/dev/null || echo "systemd-resolved не активен"
        systemctl is-enabled systemd-resolved 2>/dev/null || echo "systemd-resolved не настроен"
        echo ""
        echo "--- Boot time сетевые задачи ---"
        systemctl list-dependencies multi-user.target | grep -E "(network|dhcp)" || echo "Зависимости не найдены"
        echo ""
        echo "--- rc.local сетевые команды (если есть) ---"
        if [[ -f /etc/rc.local ]]; then
            grep -E "(ip |route |iptables|ifconfig)" /etc/rc.local 2>/dev/null || echo "Сетевые команды в rc.local не найдены"
        else
            echo "/etc/rc.local не существует"
        fi
        echo ""
        echo "--- Crontab сетевые задачи ---"
        crontab -l 2>/dev/null | grep -E "(ip |route |iptables|ifconfig)" || echo "Crontab сетевые задачи не найдены"
        grep -r "ip \|route \|iptables\|ifconfig" /etc/cron.* 2>/dev/null | head -10 || echo "Системные cron сетевые задачи не найдены"
    } > "$output_file"
}

# Создание скрипта восстановления с персистентностью
create_restore_script() {
    local restore_script="${OUTPUT_DIR}/restore_network_config.sh"
    log "INFO" "Создание скрипта восстановления с персистентностью..."
    
    cat > "$restore_script" << 'EOF'
#!/bin/bash

# Скрипт восстановления персистентных сетевых настроек
# Обеспечивает сохранение настроек после перезагрузки

set -euo pipefail

BACKUP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONFIG_DIR="${BACKUP_DIR}/config_backup"
PERSISTENCE_FILE="${BACKUP_DIR}/10_persistence_info.txt"

# Цвета
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

log() {
    local level=$1
    shift
    local message="$*"
    case $level in
        "INFO") echo -e "${GREEN}[INFO]${NC} ${message}" ;;
        "WARN") echo -e "${YELLOW}[WARN]${NC} ${message}" ;;
        "ERROR") echo -e "${RED}[ERROR]${NC} ${message}" ;;
    esac
}

# Проверка прав root
check_root() {
    if [[ $EUID -ne 0 ]]; then
        log "ERROR" "Скрипт должен запускаться с правами root"
        exit 1
    fi
}

# Определение сетевого менеджера
detect_network_manager() {
    if systemctl is-active --quiet NetworkManager; then
        echo "NetworkManager"
    elif systemctl is-active --quiet systemd-networkd; then
        echo "systemd-networkd"
    elif [[ -f /etc/network/interfaces ]] && systemctl is-active --quiet networking; then
        echo "ifupdown"
    elif command -v netplan &> /dev/null && [[ -d /etc/netplan ]]; then
        echo "netplan"
    else
        echo "unknown"
    fi
}

# Создание резервной копии
create_backup() {
    local backup_dir="/tmp/network_backup_$(date +%Y%m%d_%H%M%S)"
    mkdir -p "$backup_dir"
    
    log "INFO" "Создание резервной копии в $backup_dir"
    
    # Резервные копии конфигураций
    cp -r /etc/netplan/ "$backup_dir/" 2>/dev/null || true
    cp -r /etc/network/ "$backup_dir/" 2>/dev/null || true
    cp -r /etc/systemd/network/ "$backup_dir/" 2>/dev/null || true
    cp -r /etc/NetworkManager/ "$backup_dir/" 2>/dev/null || true
    cp /etc/hosts "$backup_dir/" 2>/dev/null || true
    cp /etc/hostname "$backup_dir/" 2>/dev/null || true
    cp /etc/resolv.conf "$backup_dir/" 2>/dev/null || true
    
    echo "$backup_dir"
}

# Восстановление для Netplan
restore_netplan() {
    log "INFO" "Восстановление настроек Netplan..."
    
    if [[ -d "$CONFIG_DIR" ]]; then
        # Очистка текущих конфигураций Netplan
        rm -f /etc/netplan/*.yaml 2>/dev/null || true
        
        # Копирование конфигураций из резервной копии
        for yaml_file in "$CONFIG_DIR"/*.yaml; do
            if [[ -f "$yaml_file" ]]; then
                cp "$yaml_file" /etc/netplan/
                log "INFO" "Восстановлен файл: $(basename "$yaml_file")"
            fi
        done
        
        # Применение настроек
        netplan generate
        netplan apply
        
        # Включение автозапуска
        systemctl enable systemd-networkd
        systemctl enable systemd-resolved
    else
        log "ERROR" "Конфигурационные файлы Netplan не найдены"
    fi
}

# Восстановление для ifupdown
restore_ifupdown() {
    log "INFO" "Восстановление настроек ifupdown..."
    
    if [[ -f "$CONFIG_DIR/interfaces" ]]; then
        cp "$CONFIG_DIR/interfaces" /etc/network/interfaces
        
        # Восстановление дополнительных конфигураций
        if [[ -d "$CONFIG_DIR/interfaces.d" ]]; then
            rm -rf /etc/network/interfaces.d/*
            cp -r "$CONFIG_DIR/interfaces.d"/* /etc/network/interfaces.d/ 2>/dev/null || true
        fi
        
        # Перезапуск networking
        systemctl enable networking
        systemctl restart networking
        
        log "INFO" "Настройки ifupdown восстановлены"
    else
        log "ERROR" "Файл interfaces не найден"
    fi
}

# Восстановление для systemd-networkd
restore_systemd_networkd() {
    log "INFO" "Восстановление настроек systemd-networkd..."
    
    # Очистка текущих настроек
    rm -f /etc/systemd/network/*.network /etc/systemd/network/*.netdev /etc/systemd/network/*.link 2>/dev/null || true
    
    # Копирование конфигураций
    for net_file in "$CONFIG_DIR"/*.network "$CONFIG_DIR"/*.netdev "$CONFIG_DIR"/*.link; do
        if [[ -f "$net_file" ]]; then
            cp "$net_file" /etc/systemd/network/
            log "INFO" "Восстановлен файл: $(basename "$net_file")"
        fi
    done
    
    # Перезапуск сервисов
    systemctl enable systemd-networkd
    systemctl enable systemd-resolved
    systemctl restart systemd-networkd
    systemctl restart systemd-resolved
}

# Восстановление для NetworkManager
restore_networkmanager() {
    log "INFO" "Восстановление настроек NetworkManager..."
    
    # Восстановление главного конфига
    if [[ -f "$CONFIG_DIR/NetworkManager.conf" ]]; then
        cp "$CONFIG_DIR/NetworkManager.conf" /etc/NetworkManager/
    fi
    
    # Восстановление соединений
    if [[ -d "$CONFIG_DIR/system-connections" ]]; then
        rm -f /etc/NetworkManager/system-connections/* 2>/dev/null || true
        cp -r "$CONFIG_DIR/system-connections"/* /etc/NetworkManager/system-connections/ 2>/dev/null || true
        chmod 600 /etc/NetworkManager/system-connections/* 2>/dev/null || true
    fi
    
    # Перезапуск NetworkManager
    systemctl enable NetworkManager
    systemctl restart NetworkManager
}

# Восстановление общих настроек
restore_common() {
    log "INFO" "Восстановление общих сетевых настроек..."
    
    # hostname
    if [[ -f "$CONFIG_DIR/hostname" ]]; then
        cp "$CONFIG_DIR/hostname" /etc/hostname
        hostname -F /etc/hostname
    fi
    
    # hosts
    if [[ -f "$CONFIG_DIR/hosts" ]]; then
        cp "$CONFIG_DIR/hosts" /etc/hosts
    fi
    
    # resolv.conf (если не управляется systemd-resolved)
    if [[ -f "$CONFIG_DIR/resolv.conf" ]] && ! systemctl is-active --quiet systemd-resolved; then
        cp "$CONFIG_DIR/resolv.conf" /etc/resolv.conf
    fi
    
    # SSH конфигурация
    if [[ -f "$CONFIG_DIR/sshd_config" ]]; then
        cp "$CONFIG_DIR/sshd_config" /etc/ssh/sshd_config
        systemctl restart ssh
    fi
}

# Восстановление firewall правил
restore_firewall() {
    log "INFO" "Восстановление настроек firewall..."
    
    # UFW
    if command -v ufw &> /dev/null; then
        # Здесь можно добавить логику восстановления UFW правил
        log "WARN" "UFW правила требуют ручного восстановления"
    fi
    
    # iptables - создание скрипта для персистентности
    if command -v iptables-save &> /dev/null; then
        log "INFO" "Создание скрипта для персистентности iptables..."
        
        cat > /etc/systemd/system/iptables-restore.service << 'IPTABLES_EOF'
[Unit]
Description=Restore iptables rules
After=network-pre.target
Before=network.target

[Service]
Type=oneshot
ExecStart=/sbin/iptables-restore /etc/iptables/rules.v4
ExecStart=/sbin/ip6tables-restore /etc/iptables/rules.v6
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
IPTABLES_EOF

        mkdir -p /etc/iptables
        
        # Сохранение текущих правил
        iptables-save > /etc/iptables/rules.v4 2>/dev/null || true
        ip6tables-save > /etc/iptables/rules.v6 2>/dev/null || true
        
        systemctl enable iptables-restore.service
        log "INFO" "Сервис iptables-restore настроен"
    fi
}

# Проверка персистентности
verify_persistence() {
    log "INFO" "Проверка персистентности настроек..."
    
    local network_mgr=$(detect_network_manager)
    
    case $network_mgr in
        "netplan")
            if systemctl is-enabled systemd-networkd &>/dev/null; then
                log "INFO" "✓ systemd-networkd включен для автозапуска"
            else
                log "WARN" "⚠ systemd-networkd НЕ включен для автозапуска"
            fi
            ;;
        "ifupdown")
            if systemctl is-enabled networking &>/dev/null; then
                log "INFO" "✓ networking service включен для автозапуска"
            else
                log "WARN" "⚠ networking service НЕ включен для автозапуска"
            fi
            ;;
        "NetworkManager")
            if systemctl is-enabled NetworkManager &>/dev/null; then
                log "INFO" "✓ NetworkManager включен для автозапуска"
            else
                log "WARN" "⚠ NetworkManager НЕ включен для автозапуска"
            fi
            ;;
        "systemd-networkd")
            if systemctl is-enabled systemd-networkd &>/dev/null; then
                log "INFO" "✓ systemd-networkd включен для автозапуска"
            else
                log "WARN" "⚠ systemd-networkd НЕ включен для автозапуска"
            fi
            ;;
    esac
    
    # Проверка systemd-resolved
    if systemctl is-enabled systemd-resolved &>/dev/null; then
        log "INFO" "✓ systemd-resolved включен для автозапуска"
    else
        log "WARN" "⚠ systemd-resolved НЕ включен для автозапуска"
    fi
}

# Главная функция
main() {
    echo "=== ВОССТАНОВЛЕНИЕ ПЕРСИСТЕНТНЫХ СЕТЕВЫХ НАСТРОЕК ==="
    
    check_root
    
    local network_mgr=$(detect_network_manager)
    log "INFO" "Обнаружен сетевой менеджер: $network_mgr"
    
    if [[ ! -d "$CONFIG_DIR" ]]; then
        log "ERROR" "Директория с конфигурациями не найдена: $CONFIG_DIR"
        exit 1
    fi
    
    echo ""
    echo "ВНИМАНИЕ: Этот скрипт:"
    echo "- Создаст резервную копию текущих настроек"
    echo "- Восстановит сетевые конфигурации из резервной копии"
    echo "- Настроит автозапуск сетевых сервисов"
    echo "- Обеспечит персистентность настроек после перезагрузки"
    echo ""
    read -p "Продолжить восстановление? (y/N): " -n 1 -r
    echo
    if [[ ! $REPLY =~ ^[Yy]$ ]]; then
        log "INFO" "Операция отменена"
        exit 0
    fi
    
    # Создание резервной копии
    local backup_path=$(create_backup)
    
    # Восстановление в зависимости от сетевого менеджера
    case $network_mgr in
        "netplan")
            restore_netplan
            ;;
        "ifupdown")
            restore_ifupdown
            ;;
        "systemd-networkd")
            restore_systemd_networkd
            ;;
        "NetworkManager")
            restore_networkmanager
            ;;
        *)
            log "WARN" "Неизвестный сетевой менеджер, применяю базовое восстановление"
            restore_common
            ;;
    esac
    
    # Восстановление общих настроек
    restore_common
    
    # Восстановление firewall
    restore_firewall
    
    # Проверка персистентности
    verify_persistence
    
    echo ""
    log "INFO" "Восстановление завершено!"
    log "INFO" "Резервная копия предыдущих настроек: $backup_path"
    echo ""
    echo "Рекомендуется:"
    echo "1. Проверить сетевые интерфейсы: ip addr show"
    echo "2. Проверить маршрутизацию: ip route show"
    echo "3. Протестировать соединение"
    echo "4. Перезагрузить сервер для полной проверки персистентности"
    echo ""
    read -p "Перезагрузить сервер сейчас? (y/N): " -n 1 -r
    echo
    if [[ $REPLY =~ ^[Yy]$ ]]; then
        log "INFO" "Перезагрузка системы..."
        reboot
    fi
}

# Обработка сигналов
trap 'log "ERROR" "Скрипт прерван"; exit 1' INT TERM

# Запуск
main "$@"
EOF

    chmod +x "$restore_script"
}

# Создание отчета
create_summary_report() {
    local report_file="${OUTPUT_DIR}/network_audit_report.txt"
    log "INFO" "Создание итогового отчета..."
    
    {
        echo "=================================="
        echo "ОТЧЕТ АУДИТА СЕТЕВЫХ НАСТРОЕК"
        echo "=================================="
        echo ""
        echo "Сервер: $HOSTNAME"
        echo "Дата: $(date)"
        echo "Директория: $OUTPUT_DIR"
        echo ""
        echo "СОБРАННАЯ ИНФОРМАЦИЯ:"
        echo "- Системная информация"
        echo "- Конфигурация сетевых интерфейсов"
        echo "- Таблицы маршрутизации"
        echo "- DNS настройки"
        echo "- Открытые порты и сервисы"
        echo "- Настройки firewall"
        echo "- Резервные копии конфигурационных файлов"
        echo "- Сетевая статистика"
        echo "- DHCP и статические настройки"
        echo "- Анализ персистентности настроек"
        echo ""
        echo "ФАЙЛЫ:"
        ls -la "$OUTPUT_DIR"/*.txt 2>/dev/null || true
        echo ""
        echo "КОНФИГУРАЦИОННЫЕ ФАЙЛЫ:"
        ls -la "${OUTPUT_DIR}/config_backup/" 2>/dev/null || true
        echo ""
        echo "ДЛЯ МИГРАЦИИ:"
        echo "1. Скопируйте всю директорию $OUTPUT_DIR на новый сервер"
        echo "2. Изучите файлы конфигурации"
        echo "3. Адаптируйте настройки под новый сервер"
        echo "4. Используйте restore_network_config.sh как основу для восстановления"
        echo ""
        echo "ВАЖНО: Всегда тестируйте настройки на новом сервере!"
    } > "$report_file"
}

# Главная функция
main() {
    log "INFO" "Запуск аудита сетевых настроек для $HOSTNAME"
    
    check_root
    create_output_dir
    
    # Сбор информации
    collect_system_info
    collect_interfaces
    collect_routing
    collect_dns
    collect_ports
    collect_firewall
    collect_config_files
    collect_network_stats
    collect_dhcp_static
    collect_persistence_info
    
    # Создание вспомогательных файлов
    create_restore_script
    create_summary_report
    
    log "INFO" "Аудит завершен успешно!"
    log "INFO" "Результаты сохранены в: $OUTPUT_DIR"
    log "INFO" "Итоговый отчет: ${OUTPUT_DIR}/network_audit_report.txt"
    
    echo ""
    echo -e "${GREEN}=== АУДИТ ЗАВЕРШЕН ===${NC}"
    echo "Директория с результатами: $OUTPUT_DIR"
    echo ""
    echo "Следующие шаги для миграции:"
    echo "1. Изучите файлы в директории"
    echo "2. Адаптируйте настройки под новый сервер"
    echo "3. Используйте restore_network_config.sh как основу"
    echo "4. Обязательно протестируйте на новом сервере!"
}

# Обработка сигналов
trap 'log "ERROR" "Скрипт прерван"; exit 1' INT TERM

# Запуск
main "$@"
