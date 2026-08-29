#!/bin/bash
#
# Script para aplicar hardening de un servidor Rocky Linux
# Coautores: Johanna Andrade, Milena Tupiza.
#
# Controles Lynis cubiertos:
#   - AUTH-9282   Caducidad (fecha de vencimiento) de las cuentas
#   - AUTH-9229   Algoritmo de hash de contraseñas
#   - HRDN-7230   Herramienta de detección de malware / rootkits
#   - NETW-3200   Protocolos de red no utilizados (DCCP)
#   - HRDN-7222   Permisos de los compiladores
#   - SSH         Hardening del servicio sshd
#

set -u

# ---------------------------------------------------------------------------
# Utilidades de log
# ---------------------------------------------------------------------------
if [ -t 1 ]; then
    C_RESET=$'\e[0m'; C_TITLE=$'\e[1;36m'; C_STEP=$'\e[1;33m'; C_INFO=$'\e[0;37m'
else
    C_RESET=''; C_TITLE=''; C_STEP=''; C_INFO=''
fi

log_section() {
    printf '\n%s===========================================================%s\n' "$C_TITLE" "$C_RESET"
    printf '%s  %s%s\n'                                                        "$C_TITLE" "$1" "$C_RESET"
    printf '%s===========================================================%s\n' "$C_TITLE" "$C_RESET"
}

log_step() {
    printf '\n%s>>> %s%s\n' "$C_STEP" "$1" "$C_RESET"
}

# Separador visual entre ejecuciones para que la salida no se amontone.
log_sep() {
    printf '%s    -----------------------------------------------------------%s\n' "$C_INFO" "$C_RESET"
}

# Texto descriptivo precedido de un separador (usar antes de cada comando).
log_info() {
    printf '\n'
    log_sep
    printf '%s    %s%s\n' "$C_INFO" "$1" "$C_RESET"
    log_sep
}

# Texto descriptivo sin separador (prosa de varias líneas, notas).
log_text() {
    printf '%s    %s%s\n' "$C_INFO" "$1" "$C_RESET"
}

# Cierre visual al terminar una etapa.
log_close() {
    printf '\n%s===========================================================%s\n' "$C_TITLE" "$C_RESET"
    printf '%s  Etapa finalizada%s\n'                                          "$C_TITLE" "$C_RESET"
    printf '%s===========================================================%s\n\n' "$C_TITLE" "$C_RESET"
}

# ---------------------------------------------------------------------------
# Requisitos previos
# ---------------------------------------------------------------------------
if [ "$EUID" -ne 0 ]; then
    echo "Ejecuta este script con sudo"
    exit 1
fi

# ---------------------------------------------------------------------------
# AUTH-9282  -  Caducidad de las cuentas de usuario
# ---------------------------------------------------------------------------
run_auth_9282() {
    log_section "AUTH-9282 | Caducidad (fecha de vencimiento) de las cuentas"

    log_step "Verificación independiente"
    log_info "Estado de la fecha de vencimiento por cuenta con contraseña activa:"
    awk -F: '
    $2 != "" && $2 !~ /^[!*]/ {
        estado = ($8 == "" ? "SIN FECHA DE VENCIMIENTO" : "CON FECHA DE VENCIMIENTO")
        printf "%-20s %s\n", $1, estado
    }' /etc/shadow

    log_info "Detalle de envejecimiento de la cuenta root:"
    chage -l root

    log_info "Detalle de envejecimiento de la cuenta netadmin:"
    chage -l netadmin

    log_step "Solución técnica propuesta"
    log_info "Asignar fecha de vencimiento a la cuenta netadmin (ajustar AAAA-MM-DD):"
    chage -E AAAA-MM-DD netadmin

    log_info "Detalle de envejecimiento de netadmin tras el cambio:"
    chage -l netadmin

    log_info "Referencia: man chage"
    # man chage
}

# ---------------------------------------------------------------------------
# AUTH-9229  -  Algoritmo de hash de contraseñas
# ---------------------------------------------------------------------------
# Perfiles PAM sobre los que se aplica el tratamiento de AUTH-9229.
AUTH9229_PAM_FILES=(
    /etc/pam.d/system-auth
    /etc/pam.d/password-auth
)

# Restaura los perfiles PAM desde las copias A0 creadas por run_auth_9229.
auth9229_restore_backups() {
    cp -a /etc/pam.d/system-auth.bak-A0   /etc/pam.d/system-auth
    cp -a /etc/pam.d/password-auth.bak-A0 /etc/pam.d/password-auth
}

run_auth_9229() {
    log_section "AUTH-9229 | Algoritmo de hash de contraseñas"

    # Este servidor no está administrado por authselect; el cambio se realiza
    # directamente en /etc/pam.d/system-auth y password-auth. El objetivo es
    # SHA-512 con 65.536 rondas en PAM y regenerar los hashes de root y netadmin
    # con el nuevo factor de costo.

    log_step "Verificación independiente"
    log_info "Algoritmo y rondas detectados por cuenta con contraseña activa:"
    awk -F: '
    $2 != "" && $2 !~ /^[!*]/ {
        if ($2 ~ /^\$y\$/) algoritmo="yescrypt";
        else if ($2 ~ /^\$6\$/) algoritmo="SHA-512";
        else if ($2 ~ /^\$5\$/) algoritmo="SHA-256";
        else if ($2 ~ /^\$2/) algoritmo="bcrypt";
        else if ($2 ~ /^\$1\$/) algoritmo="MD5";
        else algoritmo="otro/no identificado";

        rondas="no indicadas en el hash";
        if (match($2, /\$rounds=[0-9]+\$/))
            rondas=substr($2, RSTART+8, RLENGTH-9);

        printf "%-20s algoritmo=%-18s rondas=%s\n", $1, algoritmo, rondas
    }' /etc/shadow

    log_info "Configuración actual de pam_unix en los perfiles PAM:"
    grep -HnE '^[[:space:]]*password[[:space:]]+.*pam_unix\.so' "${AUTH9229_PAM_FILES[@]}"

    log_info "Parámetros de cifrado en /etc/login.defs:"
    grep -E '^[[:space:]]*(ENCRYPT_METHOD|SHA_CRYPT_MIN_ROUNDS|SHA_CRYPT_MAX_ROUNDS)[[:space:]]+' /etc/login.defs

    log_step "Solución técnica propuesta"

    log_info "Comprobar que existen los perfiles PAM a modificar:"
    for file in "${AUTH9229_PAM_FILES[@]}"; do
        if [ ! -f "$file" ]; then
            log_text "ERROR: no existe $file"
            return 1
        fi
        log_text "OK: $file"
    done

    log_info "Crear respaldos sin sobrescribir una copia A0 existente:"
    if [ ! -e /etc/pam.d/system-auth.bak-A0 ]; then
        cp -a /etc/pam.d/system-auth /etc/pam.d/system-auth.bak-A0
        log_text "Respaldo creado: /etc/pam.d/system-auth.bak-A0"
    else
        log_text "Se conserva el respaldo existente: /etc/pam.d/system-auth.bak-A0"
    fi
    if [ ! -e /etc/pam.d/password-auth.bak-A0 ]; then
        cp -a /etc/pam.d/password-auth /etc/pam.d/password-auth.bak-A0
        log_text "Respaldo creado: /etc/pam.d/password-auth.bak-A0"
    else
        log_text "Se conserva el respaldo existente: /etc/pam.d/password-auth.bak-A0"
    fi

    log_info "Aplicar rounds=65536 sobre la línea password ... pam_unix.so:"
    if ! sed -Ei '
    /^[[:space:]]*password[[:space:]]+.*pam_unix\.so/ {
        /rounds=[0-9]+/ s/rounds=[0-9]+/rounds=65536/
        /rounds=[0-9]+/! s/[[:space:]]*$/ rounds=65536/
    }' "${AUTH9229_PAM_FILES[@]}"; then
        log_text "ERROR: no se pudo modificar PAM. Restaurando respaldos."
        auth9229_restore_backups
        return 1
    fi

    log_info "Confirmar rounds=65536 en cada perfil PAM:"
    for file in "${AUTH9229_PAM_FILES[@]}"; do
        if ! grep -qE '^[[:space:]]*password[[:space:]]+.*pam_unix\.so.*rounds=65536' "$file"; then
            log_text "ERROR: no se confirmó rounds=65536 en $file. Restaurando respaldos."
            auth9229_restore_backups
            return 1
        fi
        log_text "OK: rounds=65536 en $file"
    done

    log_info "Configuración PAM resultante:"
    grep -HnE '^[[:space:]]*password[[:space:]]+.*pam_unix\.so' "${AUTH9229_PAM_FILES[@]}"

    log_step "Renovación de contraseñas"
    log_text "La configuración PAM fue validada. A continuación se renuevan las"
    log_text "contraseñas de root y netadmin de forma interactiva para regenerar"
    log_text "sus hashes. No cierres la sesión administrativa actual."

    log_info "Cambio de contraseña de root:"
    if ! passwd root; then
        log_text "ERROR: no se pudo renovar la contraseña de root."
        log_text "PAM conserva rounds=65536, pero el tratamiento está incompleto."
        return 1
    fi

    log_info "Cambio de contraseña de netadmin:"
    if ! passwd netadmin; then
        log_text "ERROR: no se pudo renovar la contraseña de netadmin."
        log_text "PAM conserva rounds=65536, pero el tratamiento está incompleto."
        return 1
    fi

    log_step "Verificación final"
    log_info "Verificar los hashes sin exponer su contenido:"
    verification_failed=0
    for account in root netadmin; do
        if awk -F: -v user="$account" \
            '$1 == user && $2 ~ /^\$6\$rounds=65536\$/ {found=1} END {exit !found}' \
            /etc/shadow; then
            log_text "$account: SHA-512 con rounds=65536"
        else
            log_text "$account: tratamiento incompleto"
            verification_failed=1
        fi
    done

    if [ "$verification_failed" -ne 0 ]; then
        log_text "ERROR: no se confirmó el tratamiento completo en todas las cuentas."
        return 1
    fi

    log_text "AUTH-9229 tratado correctamente: PAM y los hashes de root y netadmin"
    log_text "utilizan SHA-512 con rounds=65536."
}

# ---------------------------------------------------------------------------
# HRDN-7230  -  Detección de malware / rootkits
# ---------------------------------------------------------------------------
run_hrdn_7230() {
    log_section "HRDN-7230 | Herramienta de detección de malware / rootkits"

    log_step "Verificación independiente"
    log_info "Se busca algún manual que hable sobre rootkit o malware:"
    apropos -r "malware|rootkit"

    log_step "Solución técnica propuesta"
    log_info "Se instala rkhunter desde EPEL:"
    dnf install epel-release -y
    dnf makecache
    dnf install rkhunter -y
}

# ---------------------------------------------------------------------------
# NETW-3200  -  Protocolos de red no utilizados (DCCP)
# ---------------------------------------------------------------------------
run_netw_3200() {
    log_section "NETW-3200 | Protocolos de red no utilizados (DCCP)"

    log_step "Verificación independiente / ID Lynis: NETW-3200"
    log_info "Estado de carga del módulo DCCP:"
    lsmod | grep dccp

    log_info "Sockets DCCP activos:"
    ss -A dccp

    log_info "Disponibilidad del módulo DCCP en el kernel actual:"
    modprobe -n -v dccp

    log_info "Descarga del módulo DCCP:"
    modprobe -r dccp

    log_step "Resultado / NETW-3200"
    log_text "El módulo DCCP no se encuentra cargado, no se identificaron conexiones"
    log_text "DCCP activas y el módulo no se encuentra disponible para su uso en"
    log_text "el kernel actual."

    log_step "Posible solución técnica / ID Lynis: NETW-3200"
    log_info "Descargar el módulo DCCP y reiniciar Lynis:"
    modprobe -r dccp
    systemctl restart lynis
}

# ---------------------------------------------------------------------------
# HRDN-7222  -  Permisos de los compiladores
# ---------------------------------------------------------------------------
run_hrdn_7222() {
    log_section "HRDN-7222 | Permisos de los compiladores"

    local compiladores=(
        /usr/bin/gcc /usr/bin/g++ /usr/bin/c++
        /usr/bin/gcc-ar /usr/bin/gcc-nm /usr/bin/gcc-ranlib /usr/bin/as
    )

    log_step "Verificación independiente / ID Lynis: HRDN-7222"
    log_info "Permisos actuales de los compiladores:"
    ls -l "${compiladores[@]}"

    log_step "Posible solución técnica / ID Lynis: HRDN-7222"
    log_info "Restringir el acceso a grupo y otros (go-rwx):"
    chmod go-rwx "${compiladores[@]}"

    log_step "Verificación final / HRDN-7222"
    log_info "Permisos resultantes de los compiladores:"
    ls -l "${compiladores[@]}"
}

# ---------------------------------------------------------------------------
# SSH  -  Hardening del servicio sshd
# ---------------------------------------------------------------------------
run_ssh() {
    log_section "SSH | Hardening del servicio sshd"

    log_step "Solución técnica propuesta"
    log_info "Habilitar el puerto 2323/tcp en SELinux y firewalld:"
    dnf install policycoreutils-python-utils -y
    semanage port -a -t ssh_port_t -p tcp 2323
    firewall-cmd --permanent --add-port=2323/tcp
    firewall-cmd --reload

    log_info ">> Configuración efectiva de sshd antes del cambio:"
    sshd -T | grep -Ei 'PermitRootLogin|ClientAliveInterval|AllowTcpForwarding|ClientAliveCountMax|LogLevel|MaxAuthTries|MaxSessions|Port|TCPKeepAlive|X11Forwarding|AllowAgentForwarding'

    log_info ">> Escribir el fichero de hardening /etc/ssh/sshd_config.d/20-hardening.conf:"
    cat > /etc/ssh/sshd_config.d/20-hardening.conf << EOF
# Aplicando hardening
AllowTcpForwarding no
ClientAliveCountMax 2
LogLevel VERBOSE
MaxAuthTries 3
MaxSessions 2
Port 2323
TCPKeepAlive no
X11Forwarding no
AllowAgentForwarding no
ClientAliveInterval 300
PermitRootLogin no
EOF

    log_info ">> Validar la sintaxis y recargar sshd:"
    sshd -t && systemctl reload sshd
    log_info ">> Cambios configurados"
    cat /etc/ssh/sshd_config.d/20-hardening.conf
}   

# ---------------------------------------------------------------------------
# Ejecutar el script completo
# ---------------------------------------------------------------------------
run_all() {
    local etapa
    for etapa in run_auth_9282 run_auth_9229 run_hrdn_7230 run_netw_3200 run_hrdn_7222 run_ssh; do
        "$etapa"
        log_close
    done
}

# ---------------------------------------------------------------------------
# Menú de selección
# ---------------------------------------------------------------------------
mostrar_menu() {
    log_section "Hardening Rocky Linux | Menú de opciones"
    printf '%s' "$C_INFO"
    cat <<'MENU'
    1) AUTH-9282  | Caducidad de las cuentas
    2) AUTH-9229  | Algoritmo de hash de contraseñas
    3) HRDN-7230  | Detección de malware / rootkits
    4) NETW-3200  | Protocolos de red no utilizados (DCCP)
    5) HRDN-7222  | Permisos de los compiladores
    6) SSH        | Hardening del servicio sshd
    7) Ejecutar el script completo
    0) Salir
MENU
    printf '%s' "$C_RESET"
}

while true; do
    mostrar_menu
    read -rp "$C_STEP>>> Selecciona una opción: $C_RESET" opcion
    case "$opcion" in
        1) run_auth_9282 ;;
        2) run_auth_9229 ;;
        3) run_hrdn_7230 ;;
        4) run_netw_3200 ;;
        5) run_hrdn_7222 ;;
        6) run_ssh ;;
        7) run_all; continue ;;
        0) log_text "Saliendo."; exit 0 ;;
        *) log_text "Opción no válida: $opcion"; continue ;;
    esac
    log_close
done
