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
run_auth_9229() {
    log_section "AUTH-9229 | Algoritmo de hash de contraseñas"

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

    log_info "Configuración de pam_unix en los perfiles PAM:"
    grep -HnE '^[[:space:]]*password[[:space:]]+.*pam_unix\.so' /etc/pam.d/system-auth /etc/pam.d/password-auth

    log_info "Parámetros de cifrado en /etc/login.defs:"
    grep -E '^[[:space:]]*(ENCRYPT_METHOD|SHA_CRYPT_MIN_ROUNDS|SHA_CRYPT_MAX_ROUNDS)[[:space:]]+' /etc/login.defs

    log_step "Solución técnica propuesta"
    log_info "Estado actual de authselect:"
    authselect current
    authselect check

    log_info "Crear perfil personalizado a partir de sssd:"
    authselect create-profile hardened-passwords -b sssd

    log_info "Editar las plantillas del perfil personalizado:"
    nano /etc/authselect/custom/hardened-passwords/system-auth
    nano /etc/authselect/custom/hardened-passwords/password-auth

    log_info "Seleccionar y aplicar el perfil personalizado:"
    authselect select custom/hardened-passwords -b
    authselect apply-changes -b
    authselect check

    log_info "Reverificar la configuración de pam_unix:"
    grep -E '^[[:space:]]*password[[:space:]]+.*pam_unix\.so' /etc/pam.d/system-auth /etc/pam.d/password-auth

    log_info "Regenerar las contraseñas para que usen el nuevo algoritmo:"
    passwd root
    passwd netadmin

    log_info "Verificar el hash resultante de root y netadmin:"
    awk -F: '$1=="root" || $1=="netadmin" {
        if ($2 ~ /^\$6\$rounds=65536\$/)
            print $1, "SHA-512, rounds=65536";
        else
            print $1, "configuración pendiente de verificar"
    }' /etc/shadow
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
