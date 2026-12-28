export interface MenuItem {
  id: string
  label: string
  icon: string
  desc: string
  adminOnly?: boolean
}

export interface MenuGroup {
  group: string
  items: MenuItem[]
}

export const MENU: MenuGroup[] = [
  {
    group: 'Lobby',
    items: [
      { id: 'dashboard', label: 'Dashboard', icon: 'grid', desc: 'Visão geral em tempo real do firewall' },
      { id: 'sysinfo', label: 'Informações do Sistema', icon: 'cpu', desc: 'Hardware, kernel, versão e serviços' },
    ],
  },
  {
    group: 'Security',
    items: [
      { id: 'omnidefense', label: 'OmniDefense', icon: 'shield', desc: 'Egress, quarentena, ACP/1.0, entropia e integridade SHA-256' },
      { id: 'dns-shield', label: 'DNS Shield', icon: 'globe', desc: 'Bloqueio nativo de anúncios, trackers, malware e query explorer' },
      { id: 'content-shield', label: 'Content Shield', icon: 'layers', desc: 'Perfis coordenados de proteção (sem HTTPS interception)' },
      { id: 'browser-shield', label: 'Browser Shield', icon: 'eye', desc: 'Extensão opcional MV3 cosmética e pop-ups' },
      { id: 'tunnel-guardian', label: 'Tunnel Guardian', icon: 'lock', desc: 'Cloudflare :7844, Tor, proxies, VPNs e registro autorizado' },
      { id: 'active-defense', label: 'Active Defense', icon: 'shield-alert', desc: 'Bloqueio ativo, blacklist, whitelist e investigação de IPs' },
      { id: 'adaptive-defense', label: 'Adaptive Threat Defense', icon: 'shield', desc: 'Detecção multi-sinal distribuída, conntrack e mitigação adaptativa' },
      { id: 'hyperlayer', label: 'HyperLayer L1–L10', icon: 'layers', desc: 'Postura determinística em camadas de segurança' },
      { id: 'soc', label: 'Security Score & SOC', icon: 'activity', desc: 'Score operacional e correlação de incidentes' },
      { id: 'threatintel', label: 'Threat Intelligence', icon: 'radar', desc: 'Feeds e indicadores de comprometimento' },
    ],
  },
  {
    group: 'Connectivity',
    items: [
      { id: 'cloudflare', label: 'Cloudflare', icon: 'cloud', desc: 'Conta, túneis, Zero Trust, Mesh/WARP, WAF e DNS' },
      { id: 'vpn', label: 'VPN (WireGuard / IPsec)', icon: 'lock', desc: 'Túneis remotos e site-to-site' },
      { id: 'connect', label: 'AEGIS Connect', icon: 'plug', desc: 'Central de integrações e conectores' },
    ],
  },
  {
    group: 'Defense Fabric',
    items: [
      { id: 'defense-fabric', label: 'Defense Fabric (ADF)', icon: 'shield', desc: 'Agentes, descoberta, Nginx Shield, APG, baselines e incidentes' },
    ],
  },
  {
    group: 'Firewall',
    items: [
      { id: 'firewall', label: 'Regras & Rollback', icon: 'flame', desc: 'Políticas nftables transacionais com confirmação' },
      { id: 'connections', label: 'Connection States', icon: 'activity', desc: 'Tabela Netfilter conntrack ao vivo' },
      { id: 'nat', label: 'NAT & Port Forward', icon: 'shuffle', desc: 'SNAT, DNAT e redirecionamento de portas' },
      { id: 'qos', label: 'Traffic Shaping (QoS)', icon: 'gauge', desc: 'Perfis CAKE, FQ-CoDel e HTB' },
      { id: 'agl', label: 'AGL Studio', icon: 'code', desc: 'Compilador e verificador da linguagem AGL' },
    ],
  },
  {
    group: 'Interfaces',
    items: [
      { id: 'interfaces', label: 'Interfaces & Links', icon: 'network', desc: 'WAN, LAN, velocidades e contadores' },
      { id: 'devices', label: 'Device Explorer', icon: 'users', desc: 'Inventário real DHCP + ARP/NDP' },
      { id: 'zones', label: 'Zonas & Objetos', icon: 'boxes', desc: 'Segmentação, grupos e aliases' },
      { id: 'ipam', label: 'IPAM & Topologia', icon: 'share', desc: 'Alocação IP e mapa de rede local' },
    ],
  },
  {
    group: 'Routing',
    items: [
      { id: 'routing', label: 'Rotas Estáticas', icon: 'route', desc: 'Tabelas de roteamento e gateways' },
      { id: 'sdwan', label: 'Multi-WAN & SD-WAN', icon: 'git-branch', desc: 'Balanceamento, SLA e failover local' },
    ],
  },
  {
    group: 'Services',
    items: [
      { id: 'services-catalog', label: 'Service Catalog', icon: 'layers', desc: 'Inventário real, dependências e conflitos' },
      { id: 'dhcpv4', label: 'DHCPv4 Server', icon: 'server', desc: 'Pools, reservas MAC, leases ativos e PXE' },
      { id: 'dhcpv6', label: 'DHCPv6 & RA', icon: 'network', desc: 'Router Advertisements, SLAAC e prefixos IPv6' },
      { id: 'unbound', label: 'Unbound DNS', icon: 'globe', desc: 'Resolver DNSSEC, DoT, ACLs e Host Overrides' },
      { id: 'dns', label: 'DNS Intelligence', icon: 'shield', desc: 'Proteção DNS, políticas e feeds locais' },
      { id: 'ntp', label: 'NTP (Chrony)', icon: 'activity', desc: 'Sincronização horária e NTS' },
      { id: 'wol-ddns', label: 'DDNS & Wake-on-LAN', icon: 'plug', desc: 'Dynamic DNS e Magic Packet UDP/9' },
      { id: 'ids', label: 'IDS/IPS (Suricata)', icon: 'eye', desc: 'Detecção e prevenção de intrusões' },
      { id: 'nac', label: 'Captive Portal & NAC', icon: 'key', desc: 'Vouchers e controle de acesso local' },
      { id: 'haproxy-lb', label: 'HAProxy Load Balancer', icon: 'server', desc: 'Balanceador de Carga L4/L7 e Reverse Proxy' },
    ],
  },
  {
    group: 'Observability',
    items: [
      { id: 'telemetry', label: 'Telemetria & Gráficos', icon: 'trending', desc: 'Séries temporais reais e histórico local' },
      { id: 'reports', label: 'Relatórios (PDF)', icon: 'file-text', desc: 'Report Builder com geração PDF real' },
      { id: 'audit', label: 'Log Explorer', icon: 'list', desc: 'Auditoria e investigação de eventos' },
      { id: 'command-center', label: 'Command Center', icon: 'terminal', desc: 'Diagnósticos tipados e gate PTY' },
      { id: 'connection-trace', label: 'Connection Trace', icon: 'activity', desc: 'Rastreio de política em 10 estágios' },
    ],
  },
  {
    group: 'AEGIS Intelligence',
    items: [
      { id: 'ai', label: 'Assistente & Provedores', icon: 'sparkles', desc: 'Chat com streaming, provedores e políticas IA' },
    ],
  },
  {
    group: 'Integrations',
    items: [
      { id: 'zabbix', label: 'Zabbix', icon: 'bar-chart', desc: 'Wizard, template YAML 7.0/7.4 e monitoramento' },
      { id: 'grafana', label: 'Grafana', icon: 'layout', desc: 'Catálogo de 10 dashboards JSON e datasource' },
      { id: 'prometheus', label: 'Prometheus', icon: 'database', desc: 'Exporter, métricas e scrape config' },
      { id: 'migration', label: 'Migration Analyzer', icon: 'upload', desc: 'Análise dry-run OPNsense / pfSense / iptables' },
    ],
  },
  {
    group: 'Diagnostics',
    items: [
      { id: 'diagnostics', label: 'Network Diagnostics', icon: 'terminal', desc: 'Ping, dig/DNSSEC, ARP/NDP, rotas, sockets, tcpdump e validadores' },
      { id: 'lab-monitor', label: 'Laboratory Monitor', icon: 'activity', desc: 'Telemetria contínua real de AEGIS-LAB-CLIENT (VM 112)' },
    ],
  },
  {
    group: 'System',
    items: [
      { id: 'asce', label: 'State & Reconciliation', icon: 'layers', desc: 'ASCE: drift, importação segura e estado real' },
      { id: 'updates', label: 'AEGIS Updates', icon: 'download', desc: 'Canal, verificação e rollback assinado' },
      { id: 'debian-packages', label: 'Debian Packages', icon: 'package', desc: 'Inventário, instalação, remoção e simulação APT' },
      { id: 'security-updates', label: 'Security Updates', icon: 'shield', desc: 'Atualizações de segurança Debian e simulação' },
      { id: 'kernel-management', label: 'Kernel Management', icon: 'cpu', desc: 'Kernels instalados, compatibilidade e recuperação' },
      { id: 'software-repos', label: 'Software Repositories', icon: 'database', desc: 'Fontes Debian assinadas e mirrors autorizados' },
      { id: 'vulnerability-intel', label: 'Vulnerability Intelligence', icon: 'alert-triangle', desc: 'AVI: correlação CVE, severidade e remediação' },
      { id: 'update-history', label: 'Update History', icon: 'clock', desc: 'Histórico persistente de transações AGP/APT' },
      { id: 'ha', label: 'Alta Disponibilidade', icon: 'hard-drive', desc: 'Cluster AGP v1.1, quorum e failover' },
      { id: 'local-manager', label: 'Local Manager', icon: 'server', desc: 'Inventário multi-appliance e drift', adminOnly: true },
      { id: 'certificates', label: 'Certificados & Trust', icon: 'award', desc: 'TLS, CA local e renovação' },
      { id: 'users', label: 'Usuários & RBAC', icon: 'users', desc: 'Contas locais e permissões' },
      { id: 'session-security', label: 'Session Security', icon: 'lock', desc: 'Idle timeout, absolute lifetime & active sessions', adminOnly: true },
      { id: 'backup', label: 'Backup & Restore', icon: 'archive', desc: 'Exportação e restauração segura' },
      { id: 'protocol-center', label: 'AEGIS Protocols', icon: 'book', desc: 'Suíte AGP/ASP/ATP/AIP/AOP/AUP/ADP/ARP-S/AGP-Q' },
      { id: 'os-kernel', label: 'OS, Kernel & Hardware', icon: 'cpu', desc: 'Debian 13, módulos de rede e drivers' },
      { id: 'tasks-services', label: 'Tarefas & Serviços', icon: 'list', desc: 'Fila persistente e allowlist systemd' },
      { id: 'quantum', label: 'Quantum-Ready', icon: 'cpu', desc: 'OpenSSL 3.5+ ML-KEM-768 e ML-DSA-65' },
      { id: 'api-explorer', label: 'API Explorer (Dev)', icon: 'code', desc: 'Ferramenta técnica de inspeção JSON' },
    ],
  },
  {
    group: 'Help',
    items: [
      { id: 'help-faq', label: 'Help & FAQ', icon: 'book', desc: 'Offline documentation, guides and recovery' },
    ],
  },
]

export const ALL_ITEMS = MENU.flatMap(g => g.items.map(i => ({ ...i, group: g.group })))

export function findMenuItem(id: string) {
  return ALL_ITEMS.find(i => i.id === id) || { ...MENU[0].items[0], group: 'Lobby' }
}
