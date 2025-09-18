# Анализ и восстановление персистентных сетевых настроек Ubuntu server

## На исходном сервере
> sudo chmod +x network_audit.sh

> sudo ./network_audit.sh

## Копирование на новый сервер
> scp -r network_audit_* user@new-server:/tmp/

## На новом сервере
> cd /tmp/network_audit_*/

> sudo ./restore_network_config.sh
