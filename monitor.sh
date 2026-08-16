#!/usr/bin/env bash

# Blue Sentinel - Linux Security Monitor
# Ferramenta defensiva para analisar autenticacao SSH e logs de acesso web.

set -u

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ALERT_LOG="$SCRIPT_DIR/alerts.log"
REPORT_DIR="$SCRIPT_DIR/reports"

AUTH_THRESHOLD=5
WEB_IP_THRESHOLD=100
WEB_GLOBAL_THRESHOLD=1000
WEB_ERROR_THRESHOLD=30
WEB_UNIQUE_IP_THRESHOLD=10
WEB_SUSPICIOUS_PATH_THRESHOLD=3
DETAIL_LIMIT=100

RED=''
GREEN=''
YELLOW=''
BLUE=''
CYAN=''
BOLD=''
RESET=''

# Ativa cores somente quando a saida esta ligada a um terminal compativel.
init_colors() {
    if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
        RED=$'\033[31m'
        GREEN=$'\033[32m'
        YELLOW=$'\033[33m'
        BLUE=$'\033[34m'
        CYAN=$'\033[36m'
        BOLD=$'\033[1m'
        RESET=$'\033[0m'
    fi
}

# Mostra a identidade visual da ferramenta no inicio de cada tela.
show_banner() {
    printf '%b' "$CYAN$BOLD"
    printf '%s\n' \
        ' ____  _             ____             _   _            _ ' \
        '| __ )| |_   _  ___ / ___|  ___ _ __ | |_(_)_ __   ___| |' \
        "|  _ \\| | | | |/ _ \\___ \\ / _ \\ '_ \\| __| | '_ \\ / _ \\ |" \
        '| |_) | | |_| |  __/ ___) |  __/ | | | |_| | | | |  __/ |' \
        '|____/|_|\__,_|\___||____/ \___|_| |_|\__|_|_| |_|\___|_|'
    printf '%b\n' "$RESET${BLUE}Linux Security Monitor | Defensive Security$RESET"
    printf '%s\n\n' '------------------------------------------------------------'
}

# Limpa a tela apenas durante o uso interativo.
clear_screen() {
    if [[ -t 1 ]] && command -v clear >/dev/null 2>&1; then
        clear
    fi
}

# Cria os locais usados para guardar alertas e relatorios.
initialize_storage() {
    if ! mkdir -p "$REPORT_DIR" 2>/dev/null || ! touch "$ALERT_LOG" 2>/dev/null; then
        printf 'Erro: nao foi possivel preparar os arquivos em "%s".\n' "$SCRIPT_DIR" >&2
        exit 1
    fi
}

# Localiza automaticamente um log de autenticacao comum no Linux.
detect_auth_log() {
    local candidate

    for candidate in "/var/log/auth.log" "/var/log/secure" "$SCRIPT_DIR/sample_auth.log"; do
        if [[ -f "$candidate" && -r "$candidate" ]]; then
            printf '%s\n' "$candidate"
            return
        fi
    done

    printf '%s\n' "$SCRIPT_DIR/sample_auth.log"
}

# Localiza logs comuns do Apache, Nginx ou o access.log do laboratorio.
detect_web_log() {
    local candidate

    for candidate in "/var/log/apache2/access.log" "/var/log/nginx/access.log" "$HOME/access.log"; do
        if [[ -f "$candidate" && -r "$candidate" ]]; then
            printf '%s\n' "$candidate"
            return
        fi
    done

    printf '%s\n' "$HOME/access.log"
}

# Expande caminhos iniciados por ~/ porque a expansao nao ocorre dentro de variaveis.
expand_path() {
    local path="$1"

    if [[ "$path" == "~" ]]; then
        printf '%s\n' "$HOME"
    elif [[ "$path" == "~/"* ]]; then
        printf '%s/%s\n' "$HOME" "${path:2}"
    else
        printf '%s\n' "$path"
    fi
}

# Confirma se o arquivo escolhido existe e possui permissao de leitura.
validate_log_file() {
    local file="$1"

    if [[ ! -f "$file" ]]; then
        printf '%bErro:%b o arquivo "%s" nao foi encontrado.\n' "$RED" "$RESET" "$file" >&2
        return 1
    fi

    if [[ ! -r "$file" ]]; then
        printf '%bErro:%b sem permissao para ler "%s". Tente executar com sudo.\n' "$RED" "$RESET" "$file" >&2
        return 1
    fi
}

# Valida os limites numericos recebidos pelo menu ou pela linha de comando.
is_positive_integer() {
    [[ "$1" =~ ^[1-9][0-9]*$ ]]
}

# Solicita um arquivo e mantem a sugestao detectada quando Enter e pressionado.
prompt_log_file() {
    local default_file="$1"
    local input

    printf 'Arquivo sugerido: %b%s%b\n' "$YELLOW" "$default_file" "$RESET"
    read -r -p 'Caminho do arquivo [Enter para usar o sugerido]: ' input
    input="${input:-$default_file}"
    SELECTED_FILE="$(expand_path "$input")"
}

# Permite escolher entre uma saida curta, detalhada ou salva em relatorio.
choose_output_mode() {
    local choice

    printf '\n%bTipo de retorno%b\n' "$BOLD" "$RESET"
    printf '%s\n' \
        '  1) Resumido - um alerta consolidado por IP' \
        '  2) Detalhado - inclui eventos e janelas suspeitas' \
        '  3) Relatorio - resumo na tela e detalhes em arquivo'

    read -r -p 'Escolha [1]: ' choice

    case "${choice:-1}" in
        1) OUTPUT_MODE='summary' ;;
        2) OUTPUT_MODE='detailed' ;;
        3) OUTPUT_MODE='report' ;;
        *)
            printf '%bOpcao invalida. Usando o modo resumido.%b\n' "$YELLOW" "$RESET"
            OUTPUT_MODE='summary'
            ;;
    esac
}

# Colore somente a exibicao; os relatorios continuam em texto puro.
display_colored_stream() {
    local line

    while IFS= read -r line || [[ -n "$line" ]]; do
        case "$line" in
            '[ALERTA'*) printf '%b%s%b\n' "$RED$BOLD" "$line" "$RESET" ;;
            '[OK]'*) printf '%b%s%b\n' "$GREEN" "$line" "$RESET" ;;
            '[RESUMO]'*) printf '%b%s%b\n' "$CYAN$BOLD" "$line" "$RESET" ;;
            '[DETALHES]'*) printf '%b%s%b\n' "$YELLOW$BOLD" "$line" "$RESET" ;;
            *) printf '%s\n' "$line" ;;
        esac
    done
}

# Registra os resultados e apresenta a saida escolhida pelo usuario.
present_result() {
    local result_file="$1"
    local source_file="$2"
    local mode="$3"
    local output_mode="$4"
    local report_file

    if grep -q '^\[ALERTA' "$result_file"; then
        {
            printf '\n===== %s | modo=%s | arquivo=%s =====\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$mode" "$source_file"
            cat "$result_file"
        } >> "$ALERT_LOG"
    fi

    if [[ "$output_mode" == 'report' ]]; then
        report_file="$REPORT_DIR/${mode}_report_$(date '+%Y%m%d_%H%M%S').txt"
        cp "$result_file" "$report_file"
        awk '/^\[DETALHES\]/{exit} {print}' "$result_file" | display_colored_stream
        printf '\n%bRelatorio completo:%b %s\n' "$GREEN" "$RESET" "$report_file"
    else
        display_colored_stream < "$result_file"
    fi

    if grep -q '^\[ALERTA' "$result_file"; then
        printf '\n%bAlertas adicionados em:%b %s\n' "$YELLOW" "$RESET" "$ALERT_LOG"
    fi
}

# Correlaciona falhas SSH por IP e usuario e reconhece contas inexistentes.
analyze_auth_log() {
    local file="$1"
    local threshold="$2"
    local detailed="$3"

    awk -v threshold="$threshold" -v detailed="$detailed" -v detail_limit="$DETAIL_LIMIT" '
    /sshd/ && /Failed password/ {
        timestamp = $1 " " $2 " " $3
        username = "desconhecido"
        ip = "desconhecido"
        invalid_user = 0

        for (i = 1; i <= NF; i++) {
            if ($i == "for") {
                if ($(i + 1) == "invalid" && $(i + 2) == "user") {
                    username = $(i + 3)
                    invalid_user = 1
                } else {
                    username = $(i + 1)
                }
            }
            if ($i == "from") ip = $(i + 1)
        }

        if (ip != "desconhecido") {
            attempts_by_ip[ip]++
            last_event_by_ip[ip] = timestamp
        }
        if (username != "desconhecido") {
            attempts_by_user[username]++
            last_event_by_user[username] = timestamp
        }
        if (invalid_user) invalid_attempts++
        if (username == "root") root_attempts++

        total_failures++
        if (detailed && event_count < detail_limit) {
            event_count++
            events[event_count] = sprintf("%s | usuario=%s | ip=%s", timestamp, username, ip)
        }
    }

    END {
        print "[RESUMO] Analise de autenticacao SSH"
        printf "Falhas encontradas: %d\n", total_failures
        printf "Usuarios inexistentes: %d\n", invalid_attempts
        printf "Tentativas contra root: %d\n", root_attempts

        for (ip in attempts_by_ip) {
            if (attempts_by_ip[ip] >= threshold) {
                print "\n[ALERTA SSH] Possivel brute force por IP"
                printf "IP: %s\nTentativas: %d\nUltimo evento: %s\n", ip, attempts_by_ip[ip], last_event_by_ip[ip]
                alerts++
            }
        }

        for (user in attempts_by_user) {
            if (attempts_by_user[user] >= threshold) {
                print "\n[ALERTA SSH] Usuario recebeu varias tentativas"
                printf "Usuario: %s\nTentativas: %d\nUltimo evento: %s\n", user, attempts_by_user[user], last_event_by_user[user]
                alerts++
            }
        }

        if (!alerts) print "\n[OK] Nenhum evento atingiu o limite configurado."

        if (detailed) {
            print "\n[DETALHES] Eventos de autenticacao"
            for (i = 1; i <= event_count; i++) print events[i]
            if (total_failures > detail_limit) printf "... %d eventos adicionais foram omitidos.\n", total_failures - detail_limit
        }
    }
    ' "$file"
}

# Consolida trafego web por IP e minuto para reduzir alertas repetidos.
analyze_web_log() {
    local file="$1"
    local detailed="$2"

    awk -v ip_limit="$WEB_IP_THRESHOLD" -v global_limit="$WEB_GLOBAL_THRESHOLD" -v error_limit="$WEB_ERROR_THRESHOLD" -v unique_limit="$WEB_UNIQUE_IP_THRESHOLD" -v path_limit="$WEB_SUSPICIOUS_PATH_THRESHOLD" -v detailed="$detailed" -v detail_limit="$DETAIL_LIMIT" '
    NF >= 9 && $4 ~ /^\[/ {
        ip = $1
        minute = substr($4, 2, 17)
        path = $7
        status = $9
        key = minute SUBSEP ip

        requests[key]++
        requests_by_minute[minute]++
        total_by_ip[ip]++
        total_requests++

        if (!(ip in known_ip)) {
            known_ip[ip] = 1
            unique_ips++
        }
        if (!(key in seen_ip_minute)) {
            seen_ip_minute[key] = 1
            unique_by_minute[minute]++
        }
        if (status == 403 || status == 404) errors[key]++

        normalized = tolower(path)
        if (normalized ~ /(\/\.env|\/wp-login\.php|\/phpmyadmin|\/manager\/html|\/cgi-bin\/|\/admin|\/etc\/passwd|\.\.\/|%2e%2e|union.*select|cmd=)/) {
            suspicious_paths[ip]++
            last_path[ip] = substr(path, 1, 120)
        }
    }

    END {
        for (key in requests) {
            split(key, part, SUBSEP)
            minute = part[1]
            ip = part[2]

            if (requests[key] > max_requests[ip]) {
                max_requests[ip] = requests[key]
                peak_minute[ip] = minute
            }
            if (errors[key] > max_errors[ip]) max_errors[ip] = errors[key]
            if (requests[key] >= ip_limit) suspicious_windows[ip]++
        }

        for (minute in requests_by_minute) {
            if (requests_by_minute[minute] > global_peak) {
                global_peak = requests_by_minute[minute]
                global_peak_minute = minute
                global_peak_ips = unique_by_minute[minute]
            }
            if (requests_by_minute[minute] >= global_limit && unique_by_minute[minute] >= unique_limit) distributed_windows++
        }

        print "[RESUMO] Analise de acesso web"
        printf "Requisicoes analisadas: %d\n", total_requests
        printf "IPs unicos: %d\n", unique_ips
        printf "Maior volume global: %d requisicoes em %s\n", global_peak, global_peak_minute

        for (ip in total_by_ip) {
            if (suspicious_windows[ip] || max_errors[ip] >= error_limit || suspicious_paths[ip] >= path_limit) {
                classification = "atividade automatizada"
                if (max_requests[ip] >= ip_limit) classification = "possivel HTTP flood"
                if (max_errors[ip] >= error_limit) classification = classification " + muitos erros 403/404"
                if (suspicious_paths[ip] >= path_limit) classification = classification " + varredura de caminhos"

                print "\n[ALERTA WEB] IP suspeito"
                printf "IP: %s\nClassificacao: %s\n", ip, classification
                printf "Total no arquivo: %d\nMaior pico: %d requisicoes/minuto\n", total_by_ip[ip], max_requests[ip]
                printf "Minuto do pico: %s\nErros no pior minuto: %d\n", peak_minute[ip], max_errors[ip]
                printf "Janelas acima do limite: %d\nCaminhos suspeitos: %d\n", suspicious_windows[ip], suspicious_paths[ip]
                if (suspicious_paths[ip]) printf "Ultimo caminho: %s\n", last_path[ip]
                alerts++
            }
        }

        if (distributed_windows) {
            print "\n[ALERTA WEB] Possivel pico distribuido"
            printf "Janelas suspeitas: %d\nMaior pico global: %d\nIPs no maior pico: %d\n", distributed_windows, global_peak, global_peak_ips
            alerts++
        }

        if (!alerts) print "\n[OK] Nenhum evento atingiu os limites configurados."

        if (detailed) {
            print "\n[DETALHES] Janelas suspeitas"
            shown = 0
            omitted = 0
            for (key in requests) {
                if (requests[key] >= ip_limit || errors[key] >= error_limit) {
                    if (shown < detail_limit) {
                        split(key, part, SUBSEP)
                        printf "%s | ip=%s | requisicoes=%d | erros=%d\n", part[1], part[2], requests[key], errors[key]
                        shown++
                    } else omitted++
                }
            }
            if (omitted) printf "... %d janelas adicionais foram omitidas.\n", omitted
        }
    }
    ' "$file"
}

# Executa um analisador em arquivo temporario para separar dados de apresentacao.
run_analysis() {
    local mode="$1"
    local file="$2"
    local output_mode="$3"
    local detailed=0
    local result_file

    validate_log_file "$file" || return 1
    [[ "$output_mode" == 'detailed' || "$output_mode" == 'report' ]] && detailed=1
    result_file="$(mktemp)"

    printf '\n%bAnalisando %s...%b\n\n' "$CYAN" "$file" "$RESET"

    if [[ "$mode" == 'auth' ]]; then
        analyze_auth_log "$file" "$AUTH_THRESHOLD" "$detailed" > "$result_file"
    else
        analyze_web_log "$file" "$detailed" > "$result_file"
    fi

    present_result "$result_file" "$file" "$mode" "$output_mode"
    rm -f "$result_file"
}

# Permite alterar os limites durante a sessao sem editar o codigo.
configure_thresholds() {
    local value

    clear_screen
    show_banner
    printf '%bConfiguracao de limites%b\n\n' "$BOLD" "$RESET"

    read -r -p "Falhas SSH [$AUTH_THRESHOLD]: " value
    [[ -z "$value" ]] || { is_positive_integer "$value" && AUTH_THRESHOLD="$value"; }

    read -r -p "Requisicoes web por IP/minuto [$WEB_IP_THRESHOLD]: " value
    [[ -z "$value" ]] || { is_positive_integer "$value" && WEB_IP_THRESHOLD="$value"; }

    read -r -p "Requisicoes globais/minuto [$WEB_GLOBAL_THRESHOLD]: " value
    [[ -z "$value" ]] || { is_positive_integer "$value" && WEB_GLOBAL_THRESHOLD="$value"; }

    read -r -p "Erros 403/404 por IP/minuto [$WEB_ERROR_THRESHOLD]: " value
    [[ -z "$value" ]] || { is_positive_integer "$value" && WEB_ERROR_THRESHOLD="$value"; }

    printf '\n%bLimites atualizados para esta execucao.%b\n' "$GREEN" "$RESET"
    pause_screen
}

# Exibe o historico sem alterar os eventos registrados anteriormente.
view_alerts() {
    clear_screen
    show_banner
    printf '%bHistorico de alertas%b\n\n' "$BOLD" "$RESET"

    if [[ ! -s "$ALERT_LOG" ]]; then
        printf '%bNenhum alerta registrado.%b\n' "$GREEN" "$RESET"
    elif command -v less >/dev/null 2>&1; then
        less "$ALERT_LOG"
    else
        cat "$ALERT_LOG"
    fi

    pause_screen
}

# Remove o historico somente depois de uma confirmacao explicita.
clear_alerts() {
    local answer

    read -r -p 'Deseja apagar todo o historico de alertas? [s/N]: ' answer
    if [[ "$answer" =~ ^[sS]$ ]]; then
        : > "$ALERT_LOG"
        printf '%bHistorico apagado.%b\n' "$GREEN" "$RESET"
    else
        printf 'Operacao cancelada.\n'
    fi
    pause_screen
}

# Apresenta conceitos, limites e cuidados de interpretacao dos resultados.
show_help_screen() {
    clear_screen
    show_banner
    printf '%bSobre a ferramenta%b\n\n' "$BOLD" "$RESET"
    printf '%s\n' \
        'AUTH: correlaciona falhas SSH pelo mesmo IP ou usuario.' \
        'WEB: procura picos por minuto, erros 403/404 e caminhos sensiveis.' \
        'RESUMIDO: consolida varias janelas em um unico alerta por IP.' \
        'DETALHADO: mostra ate 100 eventos ou janelas suspeitas.' \
        'RELATORIO: salva a analise completa dentro da pasta reports.' \
        '' \
        'Os alertas sao heuristicas. Um pico nao confirma sozinho um DDoS.' \
        'Os limites devem ser ajustados conforme a linha de base do ambiente.' \
        'A ferramenta nao bloqueia IPs e nao altera configuracoes do sistema.'
    pause_screen
}

# Mantem a navegacao organizada depois de cada resultado exibido.
pause_screen() {
    printf '\n'
    read -r -p 'Pressione Enter para voltar ao menu...' _
}

# Tela interativa para analisar eventos de autenticacao.
auth_screen() {
    clear_screen
    show_banner
    printf '%bAnalise de autenticacao SSH%b\n\n' "$BOLD" "$RESET"
    prompt_log_file "$(detect_auth_log)"
    choose_output_mode
    run_analysis 'auth' "$SELECTED_FILE" "$OUTPUT_MODE"
    pause_screen
}

# Tela interativa para analisar logs Apache ou Nginx.
web_screen() {
    clear_screen
    show_banner
    printf '%bAnalise de acesso web%b\n\n' "$BOLD" "$RESET"
    prompt_log_file "$(detect_web_log)"
    choose_output_mode
    run_analysis 'web' "$SELECTED_FILE" "$OUTPUT_MODE"
    pause_screen
}

# Executa as fontes detectadas automaticamente em modo resumido.
quick_scan() {
    local auth_file
    local web_file

    clear_screen
    show_banner
    auth_file="$(detect_auth_log)"
    web_file="$(detect_web_log)"

    printf '%bVarredura rapida automatica%b\n' "$BOLD" "$RESET"
    if [[ -f "$auth_file" && -r "$auth_file" ]]; then
        run_analysis 'auth' "$auth_file" 'summary'
    else
        printf '%bLog de autenticacao nao encontrado.%b\n' "$YELLOW" "$RESET"
    fi

    if [[ -f "$web_file" && -r "$web_file" ]]; then
        run_analysis 'web' "$web_file" 'summary'
    else
        printf '%bLog web nao encontrado.%b\n' "$YELLOW" "$RESET"
    fi
    pause_screen
}

# Menu principal exibido quando o script e iniciado sem argumentos.
interactive_menu() {
    local choice

    while true; do
        clear_screen
        show_banner
        printf '%bMenu principal%b\n\n' "$BOLD" "$RESET"
        printf '%s\n' \
            '  1) Analisar autenticacao SSH' \
            '  2) Analisar acesso web' \
            '  3) Executar varredura rapida' \
            '  4) Configurar limites' \
            '  5) Consultar historico de alertas' \
            '  6) Limpar historico de alertas' \
            '  7) Ajuda e conceitos de seguranca' \
            '  0) Sair'
        printf '\n'
        read -r -p 'Escolha uma opcao: ' choice

        case "$choice" in
            1) auth_screen ;;
            2) web_screen ;;
            3) quick_scan ;;
            4) configure_thresholds ;;
            5) view_alerts ;;
            6) clear_alerts ;;
            7) show_help_screen ;;
            0)
                printf '\n%bBlue Sentinel encerrado.%b\n' "$CYAN" "$RESET"
                break
                ;;
            *)
                printf '%bOpcao invalida.%b\n' "$RED" "$RESET"
                sleep 1
                ;;
        esac
    done
}

# Exibe a ajuda para execucao automatizada sem abrir o menu.
show_cli_help() {
    show_banner
    printf '%s\n' \
        'Uso interativo:' \
        '  ./monitor.sh' \
        '' \
        'Uso automatizado:' \
        '  ./monitor.sh ARQUIVO auth [LIMITE] [summary|detailed|report]' \
        '  ./monitor.sh ARQUIVO web [LIMITE_IP] [LIMITE_GLOBAL] [LIMITE_ERROS] [summary|detailed|report]' \
        '' \
        'Exemplos:' \
        '  ./monitor.sh sample_auth.log auth 5 summary' \
        '  ./monitor.sh ~/access.log web 500 5000 200 report'
}

# Mantem compatibilidade com automacoes e com os comandos usados no laboratorio.
non_interactive_mode() {
    local file
    local mode
    local output_mode

    file="$(expand_path "$1")"
    mode="${2:-auth}"

    case "$mode" in
        auth)
            AUTH_THRESHOLD="${3:-$AUTH_THRESHOLD}"
            output_mode="${4:-summary}"
            is_positive_integer "$AUTH_THRESHOLD" || { printf 'Erro: limite SSH invalido.\n' >&2; exit 2; }
            ;;
        web)
            WEB_IP_THRESHOLD="${3:-$WEB_IP_THRESHOLD}"
            WEB_GLOBAL_THRESHOLD="${4:-$WEB_GLOBAL_THRESHOLD}"
            WEB_ERROR_THRESHOLD="${5:-$WEB_ERROR_THRESHOLD}"
            output_mode="${6:-summary}"
            is_positive_integer "$WEB_IP_THRESHOLD" || { printf 'Erro: limite por IP invalido.\n' >&2; exit 2; }
            is_positive_integer "$WEB_GLOBAL_THRESHOLD" || { printf 'Erro: limite global invalido.\n' >&2; exit 2; }
            is_positive_integer "$WEB_ERROR_THRESHOLD" || { printf 'Erro: limite de erros invalido.\n' >&2; exit 2; }
            ;;
        *)
            printf 'Erro: modo invalido. Use auth ou web.\n' >&2
            exit 2
            ;;
    esac

    case "$output_mode" in
        summary|detailed|report) ;;
        *) printf 'Erro: retorno invalido. Use summary, detailed ou report.\n' >&2; exit 2 ;;
    esac

    show_banner
    run_analysis "$mode" "$file" "$output_mode"
}

main() {
    init_colors

    if [[ "${1:-}" == '-h' || "${1:-}" == '--help' ]]; then
        show_cli_help
        exit 0
    fi

    initialize_storage

    if [[ $# -eq 0 ]]; then
        interactive_menu
    else
        non_interactive_mode "$@"
    fi
}

main "$@"
