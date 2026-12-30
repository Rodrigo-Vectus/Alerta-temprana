"""Portafolio de productos de los fabricantes más usados en la región.

El catálogo de CISA KEV solo nombra productos que ya tuvieron una vulnerabilidad explotada,
así que deja afuera muchos que los clientes usan (por ejemplo FortiEDR o CrowdStrike Falcon).
Esta lista completa las opciones del inventario; los nombres siguen el estilo de CISA para que,
si algún día aparecen en KEV, la coincidencia sea directa.
"""

PRODUCTS: dict[str, list[str]] = {
    "Fortinet": [
        "FortiADC", "FortiAnalyzer", "FortiAP", "FortiAuthenticator", "FortiCASB", "FortiClient",
        "FortiClient EMS", "FortiCNAPP", "FortiDeceptor", "FortiDDoS", "FortiDLP", "FortiEDR",
        "FortiExtender", "FortiGate", "FortiGuard", "FortiIsolator", "FortiMail", "FortiManager",
        "FortiMonitor", "FortiNAC", "FortiNDR", "FortiOS", "FortiPAM", "FortiPortal", "FortiProxy",
        "FortiRecon", "FortiSandbox", "FortiSASE", "FortiSIEM", "FortiSOAR", "FortiSwitch",
        "FortiSwitchManager", "FortiToken", "FortiVoice", "FortiWeb", "FortiWLC", "FortiXDR",
    ],
    "Microsoft": [
        ".NET Framework", "Active Directory", "Active Directory Certificate Services", "Azure",
        "Azure Active Directory (Entra ID)", "Defender for Endpoint", "Defender for Office 365", "Edge",
        "Exchange Server", "Exchange Online", "Hyper-V", "Intune", "Internet Explorer",
        "Internet Information Services (IIS)", "Microsoft 365", "Office", "Outlook", "SharePoint",
        "SQL Server", "System Center Configuration Manager (SCCM)", "Teams", "Windows",
        "Windows Server", "Windows SMB", "Remote Desktop Services", "Win32k",
    ],
    "Cisco": [
        "Adaptive Security Appliance (ASA)", "AnyConnect Secure Mobility Client", "Catalyst",
        "Duo", "Firepower Management Center (FMC)", "Firepower Threat Defense (FTD)",
        "Identity Services Engine (ISE)", "IOS", "IOS XE", "IOS XR", "Meraki", "NX-OS",
        "Secure Email Gateway", "Secure Endpoint", "Secure Firewall", "Small Business Routers",
        "SD-WAN", "Umbrella", "Unified Communications Manager", "Webex",
    ],
    "Palo Alto Networks": ["Cortex XDR", "Cortex XSOAR", "Expedition", "GlobalProtect", "Panorama",
                           "PAN-OS", "Prisma Access", "Prisma Cloud"],
    "Check Point": ["Harmony Email & Collaboration", "Harmony Endpoint", "Quantum Security Gateway",
                    "Security Management", "SmartConsole"],
    "Sophos": ["Sophos Central", "Sophos Email", "Sophos Firewall (XG)", "Intercept X", "UTM"],
    "SonicWall": ["Email Security", "SMA100", "SMA1000", "SonicOS", "NetExtender"],
    "Juniper": ["Junos OS", "SRX Series", "EX Series", "Mist"],
    "F5": ["BIG-IP", "BIG-IP APM", "BIG-IQ", "NGINX"],
    "Citrix": ["ADC (NetScaler)", "Gateway", "ShareFile", "Virtual Apps and Desktops", "Workspace App"],
    "Ivanti": ["Connect Secure", "Endpoint Manager", "EPMM (MobileIron)", "Neurons for ITSM",
               "Policy Secure", "Virtual Traffic Manager"],
    "VMware": ["ESXi", "Horizon", "NSX", "Tools", "vCenter Server", "Workspace ONE", "Aria Operations"],
    "CrowdStrike": ["Falcon", "Falcon Identity Protection", "Falcon LogScale"],
    "SentinelOne": ["Singularity Endpoint", "Singularity Cloud", "Singularity Identity"],
    "Trend Micro": ["Apex One", "Deep Security", "Vision One", "Worry-Free Business Security"],
    "ESET": ["ESET PROTECT", "Endpoint Security", "Inspect"],
    "Kaspersky": ["Endpoint Security", "Security Center"],
    "Bitdefender": ["GravityZone"],
    "Veeam": ["Backup & Replication", "ONE", "Agent for Windows"],
    "Veritas": ["Backup Exec", "NetBackup"],
    "Commvault": ["Command Center"],
    "Atlassian": ["Bitbucket", "Confluence Data Center and Server", "Jira", "Jira Service Management"],
    "Oracle": ["Database Server", "E-Business Suite", "Java SE", "MySQL", "WebLogic Server"],
    "SAP": ["NetWeaver", "S/4HANA", "Business Objects", "Solution Manager"],
    "Apache": ["ActiveMQ", "HTTP Server", "Kafka", "Log4j", "OFBiz", "Struts", "Tomcat"],
    "Linux": ["Kernel"],
    "Red Hat": ["Enterprise Linux", "JBoss", "OpenShift"],
    "Google": ["Chromium V8", "Chrome", "Android", "Workspace"],
    "Adobe": ["Acrobat and Reader", "ColdFusion", "Commerce and Magento Open Source", "Experience Manager", "Flash Player"],
    "Apple": ["iOS", "iPadOS", "macOS", "Safari", "WebKit"],
    "Synacor": ["Zimbra Collaboration Suite (ZCS)"],
    "MikroTik": ["RouterOS"],
    "Ubiquiti": ["UniFi"],
    "Hewlett Packard Enterprise (HPE)": ["Aruba ClearPass", "ArubaOS", "Aruba Instant", "iLO", "OneView"],
    "Dell": ["iDRAC", "PowerEdge"],
    "Wazuh": ["Wazuh"],
    "Elastic": ["Elasticsearch", "Kibana"],
    "Splunk": ["Enterprise"],
    "GitLab": ["GitLab CE/EE"],
    "Jenkins": ["Jenkins"],
    "SolarWinds": ["Orion", "Serv-U", "Web Help Desk"],
    "Progress": ["MOVEit Transfer", "Telerik UI", "WS_FTP"],
    "Zoho": ["ManageEngine ADSelfService Plus", "ManageEngine Desktop Central", "ManageEngine ServiceDesk Plus (SDP)"],
    "Barracuda Networks": ["Email Security Gateway", "CloudGen Firewall"],
    "Proofpoint": ["Email Protection"],
    "Mimecast": ["Email Security"],
    "Zscaler": ["Internet Access (ZIA)", "Private Access (ZPA)", "Client Connector"],
    "Cloudflare": ["Zero Trust", "WAF"],
    "Imperva": ["WAF"],
    "Akamai": ["Kona Site Defender"],
    "Okta": ["Workforce Identity"],
    "Docker": ["Desktop", "Engine"],
    "Kubernetes": ["Kubernetes"],
    "WordPress": ["WordPress"],
    "PHP": ["PHP"],
    "OpenSSL": ["OpenSSL"],
    # --- Gestores de contraseñas y secretos
    "Passbolt": ["Passbolt CE", "Passbolt Pro", "Passbolt Cloud"],
    "Bitwarden": ["Bitwarden Server", "Bitwarden Password Manager"],
    "Vaultwarden": ["Vaultwarden"],
    "KeePass": ["KeePass"],
    "KeePassXC": ["KeePassXC"],
    "1Password": ["1Password"],
    "HashiCorp": ["Vault", "Terraform", "Consul"],
    "CyberArk": ["Privileged Access Manager", "Endpoint Privilege Manager"],
    "Delinea": ["Secret Server"],
    "BeyondTrust": ["Privileged Remote Access (PRA)", "Remote Support (RS)", "Password Safe"],
    # --- Colaboración, archivos y correo
    "Nextcloud": ["Nextcloud Server", "Nextcloud Talk", "Nextcloud Office"],
    "ownCloud": ["ownCloud", "ownCloud Infinite Scale"],
    "Roundcube": ["Roundcube Webmail"],
    "Mattermost": ["Mattermost Server"],
    "Rocket.Chat": ["Rocket.Chat"],
    "Jitsi": ["Jitsi Meet"],
    "Zoom": ["Zoom Client", "Zoom Rooms"],
    "Slack": ["Slack"],
    "Dropbox": ["Dropbox"],
    # --- Red, firewall y VPN
    "Netgate": ["pfSense"],
    "OPNsense": ["OPNsense"],
    "OpenVPN": ["OpenVPN", "OpenVPN Access Server"],
    "WireGuard": ["WireGuard"],
    "Tailscale": ["Tailscale"],
    "Arista": ["Extensible Operating System", "VeloCloud Orchestrator"],
    "TP-Link": ["Omada Controller", "Routers"],
    "Grandstream": ["UCM"],
    # --- Monitoreo, ITSM y gestión
    "Zabbix": ["Zabbix Server", "Frontend", "Zabbix Agent"],
    "Grafana Labs": ["Grafana"],
    "Prometheus": ["Prometheus"],
    "Nagios": ["Nagios XI", "Nagios Core"],
    "Paessler": ["PRTG Network Monitor"],
    "Teclib": ["GLPI"],
    "OTRS": ["OTRS", "Znuny"],
    "Freshworks": ["Freshservice"],
    "ServiceNow": ["Now Platform"],
    "Graylog": ["Graylog"],
    "Proxmox": ["Proxmox VE", "Proxmox Backup Server"],
    "Nutanix": ["AHV", "Prism"],
    "Synology": ["DiskStation Manager (DSM)"],
    "QNAP": ["QTS", "QuTS hero"],
    # --- Acceso remoto
    "TeamViewer": ["Desktop", "Remote"],
    "AnyDesk": ["AnyDesk"],
    "ConnectWise": ["ScreenConnect", "Automate"],
    "Kaseya": ["Virtual System/Server Administrator (VSA)"],
    "RustDesk": ["RustDesk"],
    "Splashtop": ["Splashtop Remote"],
    "Guacamole": ["Apache Guacamole"],
    # --- Negocio, CMS y e-learning
    "Odoo": ["Odoo"],
    "Moodle": ["Moodle"],
    "Drupal": ["Drupal Core"],
    "Joomla!": ["Joomla! CMS"],
    "WooCommerce": ["WooCommerce"],
    "Salesforce": ["Salesforce"],
    "Tango": ["Tango Gestión"],
    "Bejerman": ["Bejerman"],
    # --- Desarrollo y bases de datos
    "phpMyAdmin": ["phpMyAdmin"],
    "PostgreSQL": ["PostgreSQL"],
    "MariaDB": ["MariaDB"],
    "MongoDB": ["MongoDB"],
    "Redis": ["Redis"],
    "Node.js": ["Node.js"],
    "Python": ["Python"],
    "VMware Tanzu": ["Spring Framework", "Spring Boot", "Spring Cloud"],
    "Laravel": ["Laravel"],
    "Nginx": ["Nginx"],
    "HAProxy": ["HAProxy"],
    "Traefik": ["Traefik"],
    "GitHub": ["GitHub Enterprise Server"],
    "SonarSource": ["SonarQube"],
    "JetBrains": ["TeamCity", "YouTrack"],
    "Portainer": ["Portainer"],
    "7-Zip": ["7-Zip"],
    "RARLAB": ["WinRAR"],
}


def extra_vendors() -> list[str]:
    return list(PRODUCTS)


def products_for(vendor: str) -> list[str]:
    v = (vendor or "").strip().casefold()
    for name, items in PRODUCTS.items():
        if name.casefold() == v:
            return items
    return []


# Cómo nombra CISA ciertos productos: el inventario dice «FortiGate» pero KEV registra «FortiOS»
ALIASES: dict[str, list[str]] = {
    "fortigate": ["FortiOS"],
    "fortiproxy": ["FortiOS and FortiProxy"],
    "windows server": ["Windows"],
    "windows smb": ["Windows", "SMB"],
    "chrome": ["Chromium"],
    "srx series": ["Junos OS"],
    "ex series": ["Junos OS"],
    "big-ip apm": ["BIG-IP"],
    "sophos firewall (xg)": ["Firewall", "SFOS"],
    "adc (netscaler)": ["NetScaler", "Application Delivery Controller"],
    "gateway": ["NetScaler Gateway"],
    "azure active directory (entra id)": ["Azure AD", "Entra ID"],
    "anyconnect secure mobility client": ["AnyConnect"],
}


def name_variants(product: str) -> list[str]:
    """Variantes de un nombre para cruzarlo con KEV: completo, sin paréntesis, la sigla entre paréntesis y alias."""
    import re
    p = (product or "").strip()
    if not p:
        return []
    out = [p]
    base = re.sub(r"\s*\([^)]*\)", "", p).strip()
    if base and base != p:
        out.append(base)
    out += [x.strip() for x in re.findall(r"\(([^)]*)\)", p) if len(x.strip()) >= 3]
    out += ALIASES.get(p.casefold(), [])
    return list(dict.fromkeys(out))
