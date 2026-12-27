#include <QApplication>
#include <QCheckBox>
#include <QColor>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileInfo>
#include <QFont>
#include <QFrame>
#include <QHBoxLayout>
#include <QHash>
#include <QHeaderView>
#include <QIcon>
#include <QLabel>
#include <QLineEdit>
#include <QMainWindow>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QRegularExpression>
#include <QScrollBar>
#include <QSet>
#include <QStandardPaths>
#include <QTabWidget>
#include <QTableWidget>
#include <QTextStream>
#include <QTimer>
#include <QVBoxLayout>
#include <QWidget>

#include <algorithm>
#include <cmath>
#include <pwd.h>
#include <signal.h>
#include <sys/statvfs.h>
#include <unistd.h>

namespace {

static const QString INITD_DIR = QStringLiteral("/etc/rc.d/init.d");
static const QString RC5_DIR = QStringLiteral("/etc/rc.d/rc5.d");
static const QString RCSYSINIT_DIR = QStringLiteral("/etc/rc.d/rcsysinit.d");
static const QString CTL_PATH = QStringLiteral("/usr/libexec/orion-service-ctl");

static const QSet<QString> INTERNAL_BOOT_SCRIPTS = {
    QStringLiteral("rc"),
    QStringLiteral("halt"),
    QStringLiteral("reboot"),
    QStringLiteral("checkfs"),
    QStringLiteral("cleanfs"),
    QStringLiteral("console"),
    QStringLiteral("localnet"),
    QStringLiteral("modules"),
    QStringLiteral("mountfs"),
    QStringLiteral("mountvirtfs"),
    QStringLiteral("sendsignals"),
    QStringLiteral("setclock"),
    QStringLiteral("swap"),
    QStringLiteral("sysctl"),
    QStringLiteral("template"),
    QStringLiteral("udev_retry"),
    QStringLiteral("alsa"),
    QStringLiteral("alsa-volume"),
    QStringLiteral("functions"),
    QStringLiteral("network-fix"),
    QStringLiteral("orion-dev-links"),
    QStringLiteral("orion-hw"),
    QStringLiteral("orion-live-setup"),
    QStringLiteral("orion-nvidia-boot"),
    QStringLiteral("orion-fstrim"),
};

static const QSet<QString> CRITICAL_SERVICES = {
    QStringLiteral("dbus"),
    QStringLiteral("dbus-session"),
    QStringLiteral("xdm"),
    QStringLiteral("labwc"),
    QStringLiteral("udev"),
    QStringLiteral("networkmanager"),
    QStringLiteral("network"),
    QStringLiteral("sshd"),
};

enum class ServiceKind {
    SysvInit = 0,
    SystemDaemon = 1,
    SessionDaemon = 2,
};

struct ProcInfo {
    qint64 pid = 0;
    qint64 ppid = 0;
    uid_t uid = 0;
    QString user;
    QString comm;
    QString cmdline;
    qint64 rssKb = 0;
    qint64 swapKb = 0;
    int threads = 1;
    quint64 cpuTicks = 0;       // utime + stime
    quint64 startTicks = 0;     // starttime from /proc/pid/stat
    quint64 majflt = 0;         // major page faults from disk
    bool ioReadable = false;
    quint64 ioReadBytes = 0;
    quint64 ioWriteBytes = 0;
    quint64 ioRchar = 0;
    quint64 ioWchar = 0;
    double cpuPercent = 0.0;
    double ioBytesPerSec = 0.0;
    double majfltBytesPerSec = 0.0;
    qint64 uptimeSec = 0;
    bool isKernelThread = false;
};

struct PrevProcSample {
    quint64 startTicks = 0;
    quint64 cpuTicks = 0;
    quint64 ioBytes = 0;
    quint64 majflt = 0;
    bool ioReadable = false;
};

struct SysOverview {
    double cpuPercent = 0.0;
    int cpuCores = 1;
    QString loadAvg = QStringLiteral("0.00");
    qint64 memTotalKb = 0;
    qint64 memUsedKb = 0;
    qint64 swapTotalKb = 0;
    qint64 swapUsedKb = 0;
    quint64 diskTotalBytes = 0;
    quint64 diskUsedBytes = 0;
    double diskReadBps = 0.0;
    double diskWriteBps = 0.0;
    double uptimeSec = 0.0;
    int totalProcesses = 0;
};

struct ServiceItem {
    QString key;                // Unique stable identifier
    QString name;               // Display name
    ServiceKind kind = ServiceKind::SysvInit;
    QString originLabel;        // "SysVinit", "Daemon Sistema", "Sessao Zenith"
    QString description;
    bool installed = true;
    bool running = false;
    bool oneshotActive = false; // e.g., orion-firewall, orion-zram
    QString activeTag;          // e.g., "Ativo (ZRAM)", "Ativo (Firewall)"
    bool enabledAtBoot = false;
    QString bootTag;
    qint64 primaryPid = 0;
    QList<qint64> pids;
    uid_t ownerUid = 0;
    double cpuPercent = 0.0;
    qint64 rssKb = 0;
    qint64 swapKb = 0;
    bool ioReadable = false;
    quint64 ioReadBytes = 0;
    quint64 ioWriteBytes = 0;
    double ioBytesPerSec = 0.0;
    quint64 majfltBytes = 0;
    double majfltBytesPerSec = 0.0;
    int threads = 0;
    qint64 uptimeSec = 0;
    bool internalBoot = false;
};

struct DockerContainer {
    QString id;
    QString name;
    QString image;
    QString status;
    QString state;
    double cpuPercent = -1.0;
    QString cpuText = QStringLiteral("—");
    qint64 memBytes = -1;
    QString memText = QStringLiteral("—");
    qint64 blockIoBytes = -1;
    QString blockIoText = QStringLiteral("—");
    qint64 netIoBytes = -1;
    QString netIoText = QStringLiteral("—");
};

static QString formatKb(qint64 kb) {
    if (kb <= 0) return QStringLiteral("—");
    if (kb >= 1024LL * 1024LL) return QString::number(kb / (1024.0 * 1024.0), 'f', 2) + QStringLiteral(" GiB");
    if (kb >= 1024LL) return QString::number(kb / 1024.0, 'f', 1) + QStringLiteral(" MiB");
    return QString::number(kb) + QStringLiteral(" KiB");
}

static QString formatBytes(double bytes, bool allowZero = false) {
    if (bytes < 0.0 || (!allowZero && bytes == 0.0)) return QStringLiteral("—");
    if (bytes >= 1024.0 * 1024.0 * 1024.0) return QString::number(bytes / (1024.0 * 1024.0 * 1024.0), 'f', 2) + QStringLiteral(" GiB");
    if (bytes >= 1024.0 * 1024.0) return QString::number(bytes / (1024.0 * 1024.0), 'f', 1) + QStringLiteral(" MiB");
    if (bytes >= 1024.0) return QString::number(bytes / 1024.0, 'f', 1) + QStringLiteral(" KiB");
    return QString::number(static_cast<qint64>(std::llround(bytes))) + QStringLiteral(" B");
}

static QString formatRate(double bps) {
    if (bps < 0.0) return QStringLiteral("—");
    if (bps >= 1024.0 * 1024.0) return QString::number(bps / (1024.0 * 1024.0), 'f', 2) + QStringLiteral(" MB/s");
    if (bps >= 1024.0) return QString::number(bps / 1024.0, 'f', 1) + QStringLiteral(" KB/s");
    return QString::number(static_cast<qint64>(std::llround(bps))) + QStringLiteral(" B/s");
}

static QString formatUptime(qint64 sec) {
    if (sec <= 0) return QStringLiteral("—");
    const qint64 days = sec / 86400;
    const qint64 hours = (sec % 86400) / 3600;
    const qint64 mins = (sec % 3600) / 60;
    const qint64 rem = sec % 60;
    if (days > 0) return QStringLiteral("%1d %2h").arg(days).arg(hours);
    if (hours > 0) return QStringLiteral("%1h %2m").arg(hours).arg(mins);
    if (mins > 0) return QStringLiteral("%1m %2s").arg(mins).arg(rem);
    return QStringLiteral("%1s").arg(rem);
}

static qint64 parseDockerSizeToBytes(const QString &raw) {
    static const QRegularExpression re(QStringLiteral("^\\s*([0-9]+(?:\\.[0-9]+)?)\\s*([a-zA-Z]+)?"));
    const auto m = re.match(raw.trimmed());
    if (!m.hasMatch()) return -1;
    const double val = m.captured(1).toDouble();
    const QString unit = m.captured(2).toLower();
    double mul = 1.0;
    if (unit == QStringLiteral("kib") || unit == QStringLiteral("kb") || unit == QStringLiteral("k")) mul = 1024.0;
    else if (unit == QStringLiteral("mib") || unit == QStringLiteral("mb") || unit == QStringLiteral("m")) mul = 1024.0 * 1024.0;
    else if (unit == QStringLiteral("gib") || unit == QStringLiteral("gb") || unit == QStringLiteral("g")) mul = 1024.0 * 1024.0 * 1024.0;
    else if (unit == QStringLiteral("tib") || unit == QStringLiteral("tb") || unit == QStringLiteral("t")) mul = 1024.0 * 1024.0 * 1024.0 * 1024.0;
    return static_cast<qint64>(val * mul);
}

static qint64 parseDockerPairBytes(const QString &pair) {
    const QStringList parts = pair.split('/');
    if (parts.isEmpty()) return -1;
    qint64 sum = 0;
    bool any = false;
    for (const QString &p : parts) {
        const qint64 v = parseDockerSizeToBytes(p);
        if (v >= 0) {
            sum += v;
            any = true;
        }
    }
    return any ? sum : -1;
}

static QString lookupUserName(uid_t uid, QHash<uid_t, QString> &cache) {
    auto it = cache.find(uid);
    if (it != cache.end()) return it.value();
    QString name;
    if (struct passwd *pw = getpwuid(uid)) {
        name = QString::fromUtf8(pw->pw_name);
    } else {
        name = QString::number(uid);
    }
    cache.insert(uid, name);
    return name;
}

static double readSystemUptimeSec() {
    QFile f(QStringLiteral("/proc/uptime"));
    if (!f.open(QIODevice::ReadOnly | QIODevice::Text)) return 0.0;
    const QStringList parts = QString::fromUtf8(f.readLine()).trimmed().split(' ', Qt::SkipEmptyParts);
    return parts.isEmpty() ? 0.0 : parts[0].toDouble();
}

static bool isWholeBlockDevice(const QString &dev) {
    if (dev.startsWith(QStringLiteral("loop")) ||
        dev.startsWith(QStringLiteral("ram")) ||
        dev.startsWith(QStringLiteral("zram")) ||
        dev.startsWith(QStringLiteral("dm-")) ||
        dev.startsWith(QStringLiteral("sr")) ||
        dev.startsWith(QStringLiteral("md"))) {
        return false;
    }
    if (dev.startsWith(QStringLiteral("nvme")) || dev.startsWith(QStringLiteral("mmcblk"))) {
        static const QRegularExpression partRe(QStringLiteral("p\\d+$"));
        return !partRe.match(dev).hasMatch();
    }
    if (dev.startsWith(QStringLiteral("sd")) || dev.startsWith(QStringLiteral("vd")) ||
        dev.startsWith(QStringLiteral("hd")) || dev.startsWith(QStringLiteral("xvd"))) {
        return !dev.isEmpty() && !dev.back().isDigit();
    }
    return false;
}

static bool readDiskTotalSectors(quint64 &readSec, quint64 &writeSec) {
    QFile f(QStringLiteral("/proc/diskstats"));
    if (!f.open(QIODevice::ReadOnly | QIODevice::Text)) return false;
    readSec = 0;
    writeSec = 0;
    while (!f.atEnd()) {
        const QStringList p = QString::fromUtf8(f.readLine()).simplified().split(' ');
        if (p.size() < 10) continue;
        if (!isWholeBlockDevice(p[2])) continue;
        readSec += p[5].toULongLong();
        writeSec += p[9].toULongLong();
    }
    return true;
}

static bool readSysCpuTotals(quint64 &totalTicks, quint64 &idleTicks) {
    QFile f(QStringLiteral("/proc/stat"));
    if (!f.open(QIODevice::ReadOnly | QIODevice::Text)) return false;
    const QString line = QString::fromUtf8(f.readLine()).simplified();
    if (!line.startsWith(QStringLiteral("cpu "))) return false;
    const QStringList p = line.split(' ');
    if (p.size() < 5) return false;
    totalTicks = 0;
    for (int i = 1; i < p.size() && i <= 8; ++i) {
        totalTicks += p[i].toULongLong();
    }
    idleTicks = p[4].toULongLong();
    if (p.size() > 5) idleTicks += p[5].toULongLong(); // iowait
    return true;
}

static qint64 readPidFile(const QString &path) {
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly | QIODevice::Text)) return 0;
    const QString first = QString::fromUtf8(f.readLine()).trimmed();
    bool ok = false;
    const qint64 pid = first.toLongLong(&ok);
    if (ok && pid > 1 && QDir(QStringLiteral("/proc/%1").arg(pid)).exists()) {
        return pid;
    }
    return 0;
}

static QString parseInitDescription(const QString &scriptPath) {
    QFile f(scriptPath);
    if (!f.open(QIODevice::ReadOnly | QIODevice::Text)) return {};
    int lines = 0;
    while (!f.atEnd() && lines < 65) {
        ++lines;
        const QString line = QString::fromUtf8(f.readLine()).trimmed();
        for (const char *tag : {"# Short-Description:", "# Description :", "# Description:"}) {
            const QString prefix = QString::fromLatin1(tag);
            if (line.startsWith(prefix, Qt::CaseInsensitive)) {
                return line.mid(prefix.size()).trimmed();
            }
        }
    }
    return {};
}

static QStringList candidateProcessNames(const QString &svc) {
    if (svc == QStringLiteral("networkmanager")) return {QStringLiteral("NetworkManager")};
    if (svc == QStringLiteral("cups")) return {QStringLiteral("cupsd")};
    if (svc == QStringLiteral("cups-browsed")) return {QStringLiteral("cups-browsed")};
    if (svc == QStringLiteral("bluetooth")) return {QStringLiteral("bluetoothd")};
    if (svc == QStringLiteral("avahi")) return {QStringLiteral("avahi-daemon"), QStringLiteral("avahi-dnsconfd")};
    if (svc == QStringLiteral("dbus")) return {QStringLiteral("dbus-daemon")};
    if (svc == QStringLiteral("sysklogd")) return {QStringLiteral("syslogd"), QStringLiteral("klogd")};
    if (svc == QStringLiteral("xdm")) return {QStringLiteral("sddm"), QStringLiteral("sddm-helper")};
    if (svc == QStringLiteral("udev")) return {QStringLiteral("udevd"), QStringLiteral("systemd-udevd")};
    if (svc == QStringLiteral("chronyd")) return {QStringLiteral("chronyd")};
    if (svc == QStringLiteral("postgresql")) return {QStringLiteral("postgres"), QStringLiteral("postmaster")};
    if (svc == QStringLiteral("rabbitmq-server")) return {QStringLiteral("beam.smp"), QStringLiteral("rabbitmq-server")};
    if (svc == QStringLiteral("docker")) return {QStringLiteral("dockerd"), QStringLiteral("containerd")};
    if (svc == QStringLiteral("mysql") || svc == QStringLiteral("mariadb")) return {QStringLiteral("mariadbd"), QStringLiteral("mysqld")};
    if (svc == QStringLiteral("httpd")) return {QStringLiteral("httpd"), QStringLiteral("apache2")};
    if (svc == QStringLiteral("power-profiles-daemon")) return {QStringLiteral("power-profiles-")};
    if (svc == QStringLiteral("rsyncd")) return {QStringLiteral("rsync")};
    if (svc == QStringLiteral("krb5")) return {QStringLiteral("krb5kdc"), QStringLiteral("kadmind")};
    if (svc == QStringLiteral("accounts-daemon")) return {QStringLiteral("accounts-daemon")};
    if (svc == QStringLiteral("acpid")) return {QStringLiteral("acpid")};
    if (svc == QStringLiteral("ntpd")) return {QStringLiteral("ntpd")};
    if (svc == QStringLiteral("sysmond")) return {QStringLiteral("sysmond")};
    if (svc == QStringLiteral("git-daemon")) return {QStringLiteral("git-daemon")};
    if (svc == QStringLiteral("orion-scx")) return {QStringLiteral("scx_lavd"), QStringLiteral("scx_bpfland"), QStringLiteral("scx_rusty")};
    if (svc == QStringLiteral("smartd")) return {QStringLiteral("smartd")};
    if (svc == QStringLiteral("saslauthd")) return {QStringLiteral("saslauthd")};
    if (svc == QStringLiteral("slapd")) return {QStringLiteral("slapd")};
    if (svc == QStringLiteral("gpm")) return {QStringLiteral("gpm")};
    return {svc};
}

// Checks whether the daemon binary referenced by a SysVinit script is actually installed on disk.
// Uses QFileInfo::exists() instead of isExecutable() because root-only daemons like /usr/sbin/cupsd (0700)
// are not executable by regular users yet ARE installed.
static bool checkInitScriptInstalled(const QString &svcName, const QString &scriptPath) {
    if (svcName == QStringLiteral("orion-firewall") ||
        svcName == QStringLiteral("orion-zram") ||
        svcName == QStringLiteral("orion-fstrim") ||
        svcName == QStringLiteral("xdm") ||
        INTERNAL_BOOT_SCRIPTS.contains(svcName)) {
        return true;
    }
    if (svcName == QStringLiteral("orion-scx")) {
        return QFileInfo::exists(QStringLiteral("/usr/local/bin/scx_lavd")) ||
               QFileInfo::exists(QStringLiteral("/usr/bin/scx_lavd")) ||
               QFileInfo::exists(QStringLiteral("/usr/local/bin/scx_bpfland")) ||
               QFileInfo::exists(QStringLiteral("/usr/bin/scx_bpfland"));
    }

    QFile f(scriptPath);
    if (!f.open(QIODevice::ReadOnly | QIODevice::Text)) return true;
    const QString content = QString::fromUtf8(f.readAll());

    static const QRegularExpression binRe(QStringLiteral("/(?:usr/)?(?:s?bin|libexec)/[a-zA-Z0-9._-]+"));
    static const QSet<QString> ignoreBins = {
        QStringLiteral("/bin/sh"), QStringLiteral("/bin/bash"), QStringLiteral("/usr/bin/env"),
        QStringLiteral("/bin/grep"), QStringLiteral("/bin/sed"), QStringLiteral("/bin/rm"),
        QStringLiteral("/bin/mkdir"), QStringLiteral("/bin/chmod"), QStringLiteral("/bin/chown"),
        QStringLiteral("/bin/cat"), QStringLiteral("/bin/echo"), QStringLiteral("/bin/sleep"),
        QStringLiteral("/bin/touch"), QStringLiteral("/sbin/reboot"), QStringLiteral("/usr/bin/logger"),
    };

    QSet<QString> referenced;
    auto it = binRe.globalMatch(content);
    while (it.hasNext()) {
        const QString p = it.next().captured(0);
        if (!ignoreBins.contains(p)) referenced.insert(p);
    }

    if (!referenced.isEmpty()) {
        for (const QString &p : referenced) {
            if (QFileInfo::exists(p)) return true;
            // Also check /usr prefix equivalent (LFS /sbin <-> /usr/sbin)
            if (!p.startsWith(QStringLiteral("/usr")) && QFileInfo::exists(QStringLiteral("/usr") + p)) return true;
        }
        return false;
    }

    // Fallback: check candidate binary names in standard dirs
    static const QStringList dirs = {
        QStringLiteral("/usr/sbin/"), QStringLiteral("/sbin/"),
        QStringLiteral("/usr/bin/"), QStringLiteral("/bin/"),
        QStringLiteral("/usr/libexec/"), QStringLiteral("/usr/local/bin/"),
        QStringLiteral("/usr/local/sbin/")
    };
    for (const QString &cand : candidateProcessNames(svcName)) {
        for (const QString &d : dirs) {
            if (QFileInfo::exists(d + cand)) return true;
        }
    }
    return true;
}

struct KnownDaemonSpec {
    const char *matchComm;
    const char *matchCmdlineSub; // optional substring in cmdline (for python/sh daemons)
    const char *serviceName;
    ServiceKind kind;
    const char *bootLabel;
    const char *description;
};

static const QList<KnownDaemonSpec> KNOWN_EXTRA_DAEMONS = {
    // System daemons (D-Bus / login / hardware / network)
    {"polkitd", nullptr, "polkitd", ServiceKind::SystemDaemon, "D-Bus", "Daemon de autorizacao e privilegios PolicyKit"},
    {"elogind-daemon", nullptr, "elogind", ServiceKind::SystemDaemon, "Sistema", "Gerenciador de sessoes de login e energia (elogind)"},
    {"wpa_supplicant", nullptr, "wpa_supplicant", ServiceKind::SystemDaemon, "D-Bus", "Autenticacao e controle de redes Wi-Fi (WPA/WPA2/WPA3)"},
    {"colord", nullptr, "colord", ServiceKind::SystemDaemon, "D-Bus", "Gerenciamento de perfis de cor para monitores e impressoras"},
    {"udisksd", nullptr, "udisksd", ServiceKind::SystemDaemon, "D-Bus", "Gerenciador de discos, particoes e midias removiveis"},
    {"upowerd", nullptr, "upowerd", ServiceKind::SystemDaemon, "D-Bus", "Monitoramento de energia e bateria (UPower)"},
    {"rtkit-daemon", nullptr, "rtkit-daemon", ServiceKind::SystemDaemon, "D-Bus", "Agendamento em tempo real para servicos de audio"},
    {"ModemManager", nullptr, "ModemManager", ServiceKind::SystemDaemon, "D-Bus", "Gerenciador de modems celulares e banda larga movel"},
    {"fwupd", nullptr, "fwupd", ServiceKind::SystemDaemon, "D-Bus", "Servico de atualizacao de firmware (LVFS)"},
    {"boltd", nullptr, "boltd", ServiceKind::SystemDaemon, "D-Bus", "Gerenciador de dispositivos Thunderbolt"},
    {"thermald", nullptr, "thermald", ServiceKind::SystemDaemon, "Sistema", "Controle termico dinamico de CPU"},
    {"dnsmasq", nullptr, "dnsmasq", ServiceKind::SystemDaemon, "Sistema", "Cache DNS e servidor DHCP leve"},
    {"containerd", nullptr, "containerd", ServiceKind::SystemDaemon, "Sistema", "Runtime de containers OCI (containerd)"},
    {"ollama", nullptr, "ollama", ServiceKind::SystemDaemon, "Sistema", "Servidor local de modelos LLM (Ollama)"},
    {"tailscaled", nullptr, "tailscaled", ServiceKind::SystemDaemon, "Sistema", "Daemon VPN mesh Tailscale"},

    // Zenith DE / User Session & Audio stack
    {"labwc", nullptr, "labwc", ServiceKind::SessionDaemon, "Sessao", "Compositor Wayland do ambiente Zenith DE"},
    {"zenith-shell", nullptr, "zenith-shell", ServiceKind::SessionDaemon, "Sessao", "Interface Zenith DE (Barra Superior, Dock, Launcher e Widgets)"},
    {"zenith-polkit-a", nullptr, "zenith-polkit-agent", ServiceKind::SessionDaemon, "Sessao", "Agente grafico de autenticacao Polkit do Zenith DE"},
    {"python3", "zenith-usb-monitor", "zenith-usb-monitor", ServiceKind::SessionDaemon, "Sessao", "Monitor automatico de dispositivos USB e celulares Android (MTP)"},
    {"pipewire", nullptr, "pipewire", ServiceKind::SessionDaemon, "Sessao", "Servidor multimidia de audio e video de baixa latencia (PipeWire)"},
    {"pipewire-pulse", nullptr, "pipewire-pulse", ServiceKind::SessionDaemon, "Sessao", "Camada de compatibilidade PulseAudio sobre PipeWire"},
    {"wireplumber", nullptr, "wireplumber", ServiceKind::SessionDaemon, "Sessao", "Gerenciador de sessao e roteamento de audio PipeWire"},
    {"xdg-desktop-por", "xdg-desktop-portal-wlr", "xdg-desktop-portal-wlr", ServiceKind::SessionDaemon, "Sessao", "Portal Wayland/wlroots para captura de tela e compartilhamento"},
    {"xdg-desktop-por", "xdg-desktop-portal-gtk", "xdg-desktop-portal-gtk", ServiceKind::SessionDaemon, "Sessao", "Portal GTK para dialogos de arquivos e integracao desktop"},
    {"xdg-desktop-por", nullptr, "xdg-desktop-portal", ServiceKind::SessionDaemon, "Sessao", "Portal XDG principal de integracao de aplicativos"},
    {"xdg-document-po", nullptr, "xdg-document-portal", ServiceKind::SessionDaemon, "Sessao", "Portal FUSE de documentos seguros XDG"},
    {"xdg-permission-", nullptr, "xdg-permission-store", ServiceKind::SessionDaemon, "Sessao", "Armazenamento de permissoes dos portais XDG"},
    {"at-spi-bus-laun", nullptr, "at-spi-bus", ServiceKind::SessionDaemon, "Sessao", "Barramento de acessibilidade AT-SPI"},
    {"at-spi2-registr", nullptr, "at-spi2-registryd", ServiceKind::SessionDaemon, "Sessao", "Registro de acessibilidade da sessao grafica"},
    {"gvfsd", nullptr, "gvfsd", ServiceKind::SessionDaemon, "Sessao", "Sistema de arquivos virtual GNOME/GIO (GVFS)"},
    {"ssh-agent", nullptr, "ssh-agent", ServiceKind::SessionDaemon, "Sessao", "Agente de chaves SSH da sessao"},
    {"gpg-agent", nullptr, "gpg-agent", ServiceKind::SessionDaemon, "Sessao", "Agente criptografico GnuPG da sessao"},
};

static QColor cpuColor(double pct) {
    if (pct >= 25.0) return QColor(QStringLiteral("#ff5c7c"));
    if (pct >= 5.0) return QColor(QStringLiteral("#ffb74d"));
    if (pct > 0.05) return QColor(QStringLiteral("#4dd0e1"));
    return QColor(QStringLiteral("#8899aa"));
}

static QColor ramColor(qint64 kb) {
    if (kb >= 512LL * 1024LL) return QColor(QStringLiteral("#ff708d"));
    if (kb >= 128LL * 1024LL) return QColor(QStringLiteral("#ffb74d"));
    if (kb > 0) return QColor(QStringLiteral("#d6e4f0"));
    return QColor(QStringLiteral("#8899aa"));
}

static QColor ioColor(double bps, bool exact) {
    if (bps >= 1024.0 * 1024.0) return QColor(QStringLiteral("#ff708d"));
    if (bps >= 10.0 * 1024.0) return QColor(QStringLiteral("#ffb74d"));
    if (bps > 0.0) return QColor(QStringLiteral("#4dd0e1"));
    return exact ? QColor(QStringLiteral("#a8b8c8")) : QColor(QStringLiteral("#7f8c9a"));
}

} // namespace

class OrionDashWindow : public QMainWindow {
public:
    explicit OrionDashWindow(QWidget *parent = nullptr) : QMainWindow(parent) {
        clkTck_ = std::max<long>(1, sysconf(_SC_CLK_TCK));
        pageSize_ = std::max<long>(4096, sysconf(_SC_PAGESIZE));
        myUid_ = getuid();
        wallTimer_.start();

        setWindowTitle(QStringLiteral("Painel de Servicos Orion — Orion OS"));
        resize(1220, 740);

        QIcon appIcon = QIcon::fromTheme(QStringLiteral("orion-logo"));
        if (appIcon.isNull() && QFile::exists(QStringLiteral("/usr/share/pixmaps/orion-logo.png"))) {
            appIcon = QIcon(QStringLiteral("/usr/share/pixmaps/orion-logo.png"));
        }
        if (!appIcon.isNull()) setWindowIcon(appIcon);

        auto *central = new QWidget(this);
        auto *rootLayout = new QVBoxLayout(central);
        rootLayout->setContentsMargins(14, 12, 14, 12);
        rootLayout->setSpacing(10);

        // Cabecalho
        auto *header = new QHBoxLayout();
        auto *logo = new QLabel(central);
        if (!appIcon.isNull()) logo->setPixmap(appIcon.pixmap(38, 38));
        auto *tbox = new QVBoxLayout();
        tbox->setSpacing(2);
        auto *title = new QLabel(QStringLiteral("Orion Service Dashboard"), central);
        QFont tf = title->font();
        tf.setPointSize(tf.pointSize() + 4);
        tf.setBold(true);
        title->setFont(tf);
        auto *sub = new QLabel(
            QStringLiteral("Servicos SysVinit, daemons ativos do sistema/sessao, monitor de processos e containers Docker — clique em qualquer coluna para ordenar"),
            central);
        sub->setStyleSheet(QStringLiteral("color: #9aa7b8;"));
        tbox->addWidget(title);
        tbox->addWidget(sub);
        header->addWidget(logo);
        header->addSpacing(8);
        header->addLayout(tbox, 1);

        autoRefreshCheck_ = new QCheckBox(QStringLiteral("Auto-atualizar (3s)"), central);
        autoRefreshCheck_->setChecked(true);
        header->addWidget(autoRefreshCheck_);
        rootLayout->addLayout(header);

        // Barra de Telemetria Global (CPU / RAM / HD & I/O / Servicos)
        rootLayout->addWidget(buildOverviewBar(central));

        // Abas: Servicos do Sistema + Todos os Processos + Containers Docker
        tabs_ = new QTabWidget(central);
        tabs_->addTab(buildServicesTab(), QIcon::fromTheme(QStringLiteral("preferences-system-services")),
                      QStringLiteral("Servicos do Sistema"));
        tabs_->addTab(buildProcessesTab(), QIcon::fromTheme(QStringLiteral("utilities-system-monitor")),
                      QStringLiteral("Todos os Processos"));
        tabs_->addTab(buildDockerTab(), QIcon::fromTheme(QStringLiteral("applications-system")),
                      QStringLiteral("Containers Docker"));
        rootLayout->addWidget(tabs_, 1);

        // Console / Log inferior
        auto *logHeader = new QHBoxLayout();
        logHeader->addWidget(new QLabel(QStringLiteral("Saida / Logs:"), central));
        auto *clearLogBtn = new QPushButton(QStringLiteral("Limpar Saida"), central);
        logHeader->addStretch();
        logHeader->addWidget(clearLogBtn);
        rootLayout->addLayout(logHeader);

        logBox_ = new QPlainTextEdit(central);
        logBox_->setReadOnly(true);
        logBox_->setMaximumHeight(125);
        logBox_->setPlaceholderText(QStringLiteral("Saida dos comandos e logs de servicos..."));
        rootLayout->addWidget(logBox_);

        statusLabel_ = new QLabel(central);
        statusLabel_->setStyleSheet(QStringLiteral("color: #9aa7b8;"));
        rootLayout->addWidget(statusLabel_);

        setCentralWidget(central);

        connect(clearLogBtn, &QPushButton::clicked, logBox_, &QPlainTextEdit::clear);

        refreshTimer_ = new QTimer(this);
        refreshTimer_->setInterval(3000);
        connect(refreshTimer_, &QTimer::timeout, this, [this]() {
            if (autoRefreshCheck_->isChecked() && !busy_) {
                refreshAllLive(false);
            }
        });
        refreshTimer_->start();

        connect(tabs_, &QTabWidget::currentChanged, this, [this](int idx) {
            if (idx == 0) populateServicesTable();
            else if (idx == 1) populateProcessesTable();
            else if (idx == 2) reloadDocker();
        });

        // Primeira leitura imediata + warm-up em 700ms para popular taxas de CPU% e Disco I/O instantaneamente
        refreshAllLive(true);
        QTimer::singleShot(700, this, [this]() {
            if (!busy_) refreshAllLive(false);
        });
    }

private:
    QWidget *buildOverviewBar(QWidget *parent) {
        auto *box = new QWidget(parent);
        auto *lay = new QHBoxLayout(box);
        lay->setContentsMargins(0, 0, 0, 0);
        lay->setSpacing(10);

        auto makeCard = [&](const QString &heading, const QString &accentHex, QLabel **mainLbl, QLabel **subLbl) {
            auto *card = new QFrame(box);
            card->setFrameShape(QFrame::StyledPanel);
            card->setStyleSheet(QStringLiteral(
                "QFrame { background: rgba(255,255,255,0.04); border: 1px solid rgba(255,255,255,0.10); "
                "border-left: 3px solid %1; border-radius: 6px; }")
                .arg(accentHex));
            auto *cl = new QVBoxLayout(card);
            cl->setContentsMargins(10, 7, 10, 7);
            cl->setSpacing(2);

            auto *hl = new QLabel(heading, card);
            hl->setStyleSheet(QStringLiteral("color: #8f9fb3; font-size: 11px; font-weight: bold; border: none; background: transparent;"));
            *mainLbl = new QLabel(QStringLiteral("—"), card);
            (*mainLbl)->setStyleSheet(QStringLiteral("font-size: 14px; font-weight: bold; color: %1; border: none; background: transparent;").arg(accentHex));
            *subLbl = new QLabel(QStringLiteral("Coletando..."), card);
            (*subLbl)->setStyleSheet(QStringLiteral("color: #9aa7b8; font-size: 11px; border: none; background: transparent;"));

            cl->addWidget(hl);
            cl->addWidget(*mainLbl);
            cl->addWidget(*subLbl);
            return card;
        };

        lay->addWidget(makeCard(QStringLiteral("CPU DO SISTEMA"), QStringLiteral("#38bdf8"), &ovCpuMain_, &ovCpuSub_), 1);
        lay->addWidget(makeCard(QStringLiteral("MEMORIA RAM & SWAP"), QStringLiteral("#a78bfa"), &ovMemMain_, &ovMemSub_), 1);
        lay->addWidget(makeCard(QStringLiteral("HD / DISCO (/) & I/O"), QStringLiteral("#34d399"), &ovDiskMain_, &ovDiskSub_), 1);
        lay->addWidget(makeCard(QStringLiteral("SERVICOS & PROCESSOS"), QStringLiteral("#fbbf24"), &ovSvcMain_, &ovSvcSub_), 1);

        return box;
    }

    QWidget *buildServicesTab() {
        auto *page = new QWidget(this);
        auto *lay = new QVBoxLayout(page);

        auto *filterBar = new QHBoxLayout();
        searchEdit_ = new QLineEdit(page);
        searchEdit_->setPlaceholderText(QStringLiteral("Filtrar servicos ou daemons (ex: pipewire, cups, network, zenith, sshd, postgresql)..."));
        searchEdit_->setClearButtonEnabled(true);
        onlyRunningCheck_ = new QCheckBox(QStringLiteral("Apenas ativos"), page);
        onlyRunningCheck_->setChecked(false);
        showInternalCheck_ = new QCheckBox(QStringLiteral("Scripts internos / nao instalados"), page);
        auto *refreshBtn = new QPushButton(QIcon::fromTheme(QStringLiteral("view-refresh")), QStringLiteral("Atualizar"), page);

        filterBar->addWidget(searchEdit_, 1);
        filterBar->addWidget(onlyRunningCheck_);
        filterBar->addWidget(showInternalCheck_);
        filterBar->addWidget(refreshBtn);
        lay->addLayout(filterBar);

        sysvTable_ = new QTableWidget(0, 11, page);
        sysvTable_->setHorizontalHeaderLabels({
            QStringLiteral("Servico"),
            QStringLiteral("Origem"),
            QStringLiteral("Status"),
            QStringLiteral("No Boot"),
            QStringLiteral("PID"),
            QStringLiteral("CPU %"),
            QStringLiteral("RAM"),
            QStringLiteral("HD / I/O"),
            QStringLiteral("Threads"),
            QStringLiteral("Tempo Ativo"),
            QStringLiteral("Descricao"),
        });
        sysvTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
        sysvTable_->setSelectionMode(QAbstractItemView::SingleSelection);
        sysvTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
        sysvTable_->setAlternatingRowColors(true);
        sysvTable_->verticalHeader()->setVisible(false);

        auto *hdr = sysvTable_->horizontalHeader();
        hdr->setSectionsClickable(true);
        hdr->setSortIndicatorShown(true);
        hdr->setSortIndicator(svcSortCol_, svcSortOrder_);
        for (int c = 0; c < 10; ++c) hdr->setSectionResizeMode(c, QHeaderView::ResizeToContents);
        hdr->setSectionResizeMode(10, QHeaderView::Stretch);
        lay->addWidget(sysvTable_, 1);

        auto *btnBar = new QHBoxLayout();
        startBtn_ = new QPushButton(QIcon::fromTheme(QStringLiteral("media-playback-start")), QStringLiteral("Iniciar"), page);
        stopBtn_ = new QPushButton(QIcon::fromTheme(QStringLiteral("media-playback-stop")), QStringLiteral("Parar"), page);
        restartBtn_ = new QPushButton(QIcon::fromTheme(QStringLiteral("view-refresh")), QStringLiteral("Reiniciar"), page);
        reloadBtn_ = new QPushButton(QStringLiteral("Recarregar"), page);
        bootToggleBtn_ = new QPushButton(QIcon::fromTheme(QStringLiteral("system-run")), QStringLiteral("Ativar/Desativar no Boot"), page);
        logsBtn_ = new QPushButton(QIcon::fromTheme(QStringLiteral("text-x-log")), QStringLiteral("Ver Log"), page);

        btnBar->addWidget(startBtn_);
        btnBar->addWidget(stopBtn_);
        btnBar->addWidget(restartBtn_);
        btnBar->addWidget(reloadBtn_);
        btnBar->addSpacing(12);
        btnBar->addWidget(bootToggleBtn_);
        btnBar->addStretch();
        btnBar->addWidget(logsBtn_);
        lay->addLayout(btnBar);

        connect(hdr, &QHeaderView::sectionClicked, this, [this](int col) {
            if (svcSortCol_ == col) {
                svcSortOrder_ = (svcSortOrder_ == Qt::AscendingOrder) ? Qt::DescendingOrder : Qt::AscendingOrder;
            } else {
                svcSortCol_ = col;
                // Numeric consumption / status columns default to Descending (highest/active first)
                const bool descFirst = (col == 2 || col == 5 || col == 6 || col == 7 || col == 8 || col == 9);
                svcSortOrder_ = descFirst ? Qt::DescendingOrder : Qt::AscendingOrder;
            }
            sysvTable_->horizontalHeader()->setSortIndicator(svcSortCol_, svcSortOrder_);
            populateServicesTable();
        });

        connect(searchEdit_, &QLineEdit::textChanged, this, [this](const QString &) { populateServicesTable(); });
        connect(onlyRunningCheck_, &QCheckBox::toggled, this, [this](bool) { populateServicesTable(); });
        connect(showInternalCheck_, &QCheckBox::toggled, this, [this](bool) { populateServicesTable(); });
        connect(refreshBtn, &QPushButton::clicked, this, [this]() { refreshAllLive(false); });
        connect(sysvTable_, &QTableWidget::currentCellChanged, this, [this](int, int, int, int) { updateSysvButtons(); });

        connect(startBtn_, &QPushButton::clicked, this, [this]() { runServiceAction(QStringLiteral("start")); });
        connect(stopBtn_, &QPushButton::clicked, this, [this]() { runServiceAction(QStringLiteral("stop")); });
        connect(restartBtn_, &QPushButton::clicked, this, [this]() { runServiceAction(QStringLiteral("restart")); });
        connect(reloadBtn_, &QPushButton::clicked, this, [this]() { runServiceAction(QStringLiteral("reload")); });
        connect(logsBtn_, &QPushButton::clicked, this, [this]() { runServiceAction(QStringLiteral("logs")); });
        connect(bootToggleBtn_, &QPushButton::clicked, this, [this]() {
            const ServiceItem *svc = selectedService();
            if (!svc || svc->kind != ServiceKind::SysvInit) return;
            runServiceAction(svc->enabledAtBoot ? QStringLiteral("disable") : QStringLiteral("enable"));
        });

        return page;
    }

    QWidget *buildProcessesTab() {
        auto *page = new QWidget(this);
        auto *lay = new QVBoxLayout(page);

        auto *filterBar = new QHBoxLayout();
        procSearchEdit_ = new QLineEdit(page);
        procSearchEdit_->setPlaceholderText(QStringLiteral("Filtrar processos por nome, usuario, PID ou comando..."));
        procSearchEdit_->setClearButtonEnabled(true);
        procOnlyMineCheck_ = new QCheckBox(QStringLiteral("Apenas meus processos"), page);
        procShowKernelCheck_ = new QCheckBox(QStringLiteral("Incluir threads do kernel"), page);
        auto *refreshBtn = new QPushButton(QIcon::fromTheme(QStringLiteral("view-refresh")), QStringLiteral("Atualizar"), page);

        filterBar->addWidget(procSearchEdit_, 1);
        filterBar->addWidget(procOnlyMineCheck_);
        filterBar->addWidget(procShowKernelCheck_);
        filterBar->addWidget(refreshBtn);
        lay->addLayout(filterBar);

        procTable_ = new QTableWidget(0, 9, page);
        procTable_->setHorizontalHeaderLabels({
            QStringLiteral("Processo"),
            QStringLiteral("Usuario"),
            QStringLiteral("PID"),
            QStringLiteral("CPU %"),
            QStringLiteral("RAM"),
            QStringLiteral("HD / I/O"),
            QStringLiteral("Threads"),
            QStringLiteral("Tempo Ativo"),
            QStringLiteral("Comando"),
        });
        procTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
        procTable_->setSelectionMode(QAbstractItemView::SingleSelection);
        procTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
        procTable_->setAlternatingRowColors(true);
        procTable_->verticalHeader()->setVisible(false);

        auto *hdr = procTable_->horizontalHeader();
        hdr->setSectionsClickable(true);
        hdr->setSortIndicatorShown(true);
        hdr->setSortIndicator(procSortCol_, procSortOrder_);
        for (int c = 0; c < 8; ++c) hdr->setSectionResizeMode(c, QHeaderView::ResizeToContents);
        hdr->setSectionResizeMode(8, QHeaderView::Stretch);
        lay->addWidget(procTable_, 1);

        auto *btnBar = new QHBoxLayout();
        procSummaryLabel_ = new QLabel(page);
        procSummaryLabel_->setStyleSheet(QStringLiteral("color: #9aa7b8;"));
        procTermBtn_ = new QPushButton(QIcon::fromTheme(QStringLiteral("process-stop")), QStringLiteral("Encerrar (SIGTERM)"), page);
        procKillBtn_ = new QPushButton(QIcon::fromTheme(QStringLiteral("edit-delete")), QStringLiteral("Forcar (SIGKILL)"), page);
        btnBar->addWidget(procSummaryLabel_, 1);
        btnBar->addWidget(procTermBtn_);
        btnBar->addWidget(procKillBtn_);
        lay->addLayout(btnBar);

        connect(hdr, &QHeaderView::sectionClicked, this, [this](int col) {
            if (procSortCol_ == col) {
                procSortOrder_ = (procSortOrder_ == Qt::AscendingOrder) ? Qt::DescendingOrder : Qt::AscendingOrder;
            } else {
                procSortCol_ = col;
                const bool descFirst = (col == 3 || col == 4 || col == 5 || col == 6 || col == 7);
                procSortOrder_ = descFirst ? Qt::DescendingOrder : Qt::AscendingOrder;
            }
            procTable_->horizontalHeader()->setSortIndicator(procSortCol_, procSortOrder_);
            populateProcessesTable();
        });

        connect(procSearchEdit_, &QLineEdit::textChanged, this, [this](const QString &) { populateProcessesTable(); });
        connect(procOnlyMineCheck_, &QCheckBox::toggled, this, [this](bool) { populateProcessesTable(); });
        connect(procShowKernelCheck_, &QCheckBox::toggled, this, [this](bool) { populateProcessesTable(); });
        connect(refreshBtn, &QPushButton::clicked, this, [this]() { refreshAllLive(false); });
        connect(procTable_, &QTableWidget::currentCellChanged, this, [this](int, int, int, int) { updateProcButtons(); });
        connect(procTermBtn_, &QPushButton::clicked, this, [this]() { signalSelectedProcess(SIGTERM); });
        connect(procKillBtn_, &QPushButton::clicked, this, [this]() { signalSelectedProcess(SIGKILL); });

        return page;
    }

    QWidget *buildDockerTab() {
        auto *page = new QWidget(this);
        auto *lay = new QVBoxLayout(page);

        auto *top = new QHBoxLayout();
        dockerStatusLabel_ = new QLabel(QStringLiteral("Verificando Docker..."), page);
        auto *refreshBtn = new QPushButton(QIcon::fromTheme(QStringLiteral("view-refresh")), QStringLiteral("Atualizar Containers"), page);
        top->addWidget(dockerStatusLabel_, 1);
        top->addWidget(refreshBtn);
        lay->addLayout(top);

        dockerTable_ = new QTableWidget(0, 9, page);
        dockerTable_->setHorizontalHeaderLabels({
            QStringLiteral("ID"),
            QStringLiteral("Container"),
            QStringLiteral("Imagem"),
            QStringLiteral("Estado"),
            QStringLiteral("CPU %"),
            QStringLiteral("RAM"),
            QStringLiteral("HD / Block I/O"),
            QStringLiteral("Rede I/O"),
            QStringLiteral("Status"),
        });
        dockerTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
        dockerTable_->setSelectionMode(QAbstractItemView::SingleSelection);
        dockerTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
        dockerTable_->setAlternatingRowColors(true);
        dockerTable_->verticalHeader()->setVisible(false);

        auto *hdr = dockerTable_->horizontalHeader();
        hdr->setSectionsClickable(true);
        hdr->setSortIndicatorShown(true);
        hdr->setSortIndicator(dockerSortCol_, dockerSortOrder_);
        for (int c = 0; c < 9; ++c) {
            hdr->setSectionResizeMode(c, c == 2 ? QHeaderView::Stretch : QHeaderView::ResizeToContents);
        }
        lay->addWidget(dockerTable_, 1);

        auto *btnBar = new QHBoxLayout();
        dStartBtn_ = new QPushButton(QIcon::fromTheme(QStringLiteral("media-playback-start")), QStringLiteral("Iniciar Container"), page);
        dStopBtn_ = new QPushButton(QIcon::fromTheme(QStringLiteral("media-playback-stop")), QStringLiteral("Parar Container"), page);
        dRestartBtn_ = new QPushButton(QIcon::fromTheme(QStringLiteral("view-refresh")), QStringLiteral("Reiniciar Container"), page);
        dLogsBtn_ = new QPushButton(QIcon::fromTheme(QStringLiteral("text-x-log")), QStringLiteral("Logs do Container"), page);
        btnBar->addWidget(dStartBtn_);
        btnBar->addWidget(dStopBtn_);
        btnBar->addWidget(dRestartBtn_);
        btnBar->addStretch();
        btnBar->addWidget(dLogsBtn_);
        lay->addLayout(btnBar);

        connect(hdr, &QHeaderView::sectionClicked, this, [this](int col) {
            if (dockerSortCol_ == col) {
                dockerSortOrder_ = (dockerSortOrder_ == Qt::AscendingOrder) ? Qt::DescendingOrder : Qt::AscendingOrder;
            } else {
                dockerSortCol_ = col;
                const bool descFirst = (col == 3 || col == 4 || col == 5 || col == 6 || col == 7);
                dockerSortOrder_ = descFirst ? Qt::DescendingOrder : Qt::AscendingOrder;
            }
            dockerTable_->horizontalHeader()->setSortIndicator(dockerSortCol_, dockerSortOrder_);
            populateDockerTable();
        });

        connect(refreshBtn, &QPushButton::clicked, this, [this]() { reloadDocker(); });
        connect(dockerTable_, &QTableWidget::currentCellChanged, this, [this](int, int, int, int) { updateDockerButtons(); });
        connect(dStartBtn_, &QPushButton::clicked, this, [this]() { runDockerAction(QStringLiteral("docker-start")); });
        connect(dStopBtn_, &QPushButton::clicked, this, [this]() { runDockerAction(QStringLiteral("docker-stop")); });
        connect(dRestartBtn_, &QPushButton::clicked, this, [this]() { runDockerAction(QStringLiteral("docker-restart")); });
        connect(dLogsBtn_, &QPushButton::clicked, this, [this]() { runDockerAction(QStringLiteral("docker-logs")); });

        return page;
    }

    // ------------------------------------------------------------------
    // Single-pass /proc telemetry & process snapshot
    // ------------------------------------------------------------------
    void collectSystemAndProcSnapshot() {
        const qint64 nowMs = wallTimer_.elapsed();
        const double dtSec = hasPrevSample_ ? std::max(0.05, (nowMs - prevWallMs_) / 1000.0) : 0.0;
        const double sysUptime = readSystemUptimeSec();

        overview_.uptimeSec = sysUptime;
        overview_.cpuCores = std::max<int>(1, static_cast<int>(sysconf(_SC_NPROCESSORS_ONLN)));

        // System CPU %
        quint64 curSysTotal = 0, curSysIdle = 0;
        if (readSysCpuTotals(curSysTotal, curSysIdle)) {
            if (hasPrevSample_ && curSysTotal > prevSysCpuTotal_) {
                const double dTotal = static_cast<double>(curSysTotal - prevSysCpuTotal_);
                const double dIdle = static_cast<double>(curSysIdle >= prevSysCpuIdle_ ? (curSysIdle - prevSysCpuIdle_) : 0);
                overview_.cpuPercent = std::clamp(100.0 * (1.0 - dIdle / dTotal), 0.0, 100.0);
            }
            prevSysCpuTotal_ = curSysTotal;
            prevSysCpuIdle_ = curSysIdle;
        }

        // Load average
        {
            QFile lf(QStringLiteral("/proc/loadavg"));
            if (lf.open(QIODevice::ReadOnly | QIODevice::Text)) {
                const QStringList p = QString::fromUtf8(lf.readLine()).simplified().split(' ');
                if (p.size() >= 3) {
                    overview_.loadAvg = QStringLiteral("%1 / %2 / %3").arg(p[0], p[1], p[2]);
                }
            }
        }

        // Memory & Swap
        {
            QFile mf(QStringLiteral("/proc/meminfo"));
            qint64 memTotal = 0, memAvail = 0, memFree = 0, buffers = 0, cached = 0, swapTotal = 0, swapFree = 0;
            if (mf.open(QIODevice::ReadOnly | QIODevice::Text)) {
                while (!mf.atEnd()) {
                    const QString line = QString::fromUtf8(mf.readLine());
                    const QStringList p = line.simplified().split(' ');
                    if (p.size() < 2) continue;
                    const qint64 val = p[1].toLongLong();
                    if (p[0] == QStringLiteral("MemTotal:")) memTotal = val;
                    else if (p[0] == QStringLiteral("MemAvailable:")) memAvail = val;
                    else if (p[0] == QStringLiteral("MemFree:")) memFree = val;
                    else if (p[0] == QStringLiteral("Buffers:")) buffers = val;
                    else if (p[0] == QStringLiteral("Cached:")) cached = val;
                    else if (p[0] == QStringLiteral("SwapTotal:")) swapTotal = val;
                    else if (p[0] == QStringLiteral("SwapFree:")) swapFree = val;
                }
            }
            if (memAvail <= 0) memAvail = memFree + buffers + cached;
            overview_.memTotalKb = memTotal;
            overview_.memUsedKb = std::max<qint64>(0, memTotal - memAvail);
            overview_.swapTotalKb = swapTotal;
            overview_.swapUsedKb = std::max<qint64>(0, swapTotal - swapFree);
        }

        // Root filesystem space (/)
        {
            struct statvfs vfs {};
            if (statvfs("/", &vfs) == 0 && vfs.f_blocks > 0) {
                const quint64 frsize = static_cast<quint64>(vfs.f_frsize ? vfs.f_frsize : vfs.f_bsize);
                overview_.diskTotalBytes = static_cast<quint64>(vfs.f_blocks) * frsize;
                overview_.diskUsedBytes = static_cast<quint64>(vfs.f_blocks - vfs.f_bfree) * frsize;
            }
        }

        // Global disk I/O throughput
        {
            quint64 curR = 0, curW = 0;
            if (readDiskTotalSectors(curR, curW)) {
                if (hasPrevSample_ && dtSec > 0.0) {
                    const quint64 dR = (curR >= prevDiskReadSec_) ? (curR - prevDiskReadSec_) : 0;
                    const quint64 dW = (curW >= prevDiskWriteSec_) ? (curW - prevDiskWriteSec_) : 0;
                    overview_.diskReadBps = (static_cast<double>(dR) * 512.0) / dtSec;
                    overview_.diskWriteBps = (static_cast<double>(dW) * 512.0) / dtSec;
                }
                prevDiskReadSec_ = curR;
                prevDiskWriteSec_ = curW;
            }
        }

        // Single-pass scan of /proc/<pid>
        procs_.clear();
        procIndexByPid_.clear();
        childrenByPpid_.clear();
        QHash<qint64, PrevProcSample> nextSamples;

        QDir procDir(QStringLiteral("/proc"));
        const QStringList entries = procDir.entryList(QDir::Dirs | QDir::NoDotAndDotDot);
        procs_.reserve(entries.size());

        for (const QString &entry : entries) {
            bool ok = false;
            const qint64 pid = entry.toLongLong(&ok);
            if (!ok || pid <= 0) continue;

            QFile statFile(QStringLiteral("/proc/%1/stat").arg(pid));
            if (!statFile.open(QIODevice::ReadOnly | QIODevice::Text)) continue;
            const QString statLine = QString::fromUtf8(statFile.readAll()).trimmed();
            const int lp = statLine.indexOf('(');
            const int rp = statLine.lastIndexOf(')');
            if (lp < 0 || rp <= lp) continue;

            ProcInfo pi;
            pi.pid = pid;
            pi.comm = statLine.mid(lp + 1, rp - lp - 1);
            const QStringList f = statLine.mid(rp + 2).split(' ', Qt::SkipEmptyParts);
            if (f.size() < 20) continue;

            pi.ppid = f[1].toLongLong();
            pi.majflt = f[9].toULongLong();
            pi.cpuTicks = f[11].toULongLong() + f[12].toULongLong();
            pi.threads = std::max(1, f[17].toInt());
            pi.startTicks = f[19].toULongLong();

            if (sysUptime > 0.0 && clkTck_ > 0) {
                const double startSec = static_cast<double>(pi.startTicks) / static_cast<double>(clkTck_);
                pi.uptimeSec = std::max<qint64>(0, static_cast<qint64>(sysUptime - startSec));
            }

            // /proc/<pid>/status (Uid, VmRSS, VmSwap, Threads)
            QFile statusFile(QStringLiteral("/proc/%1/status").arg(pid));
            if (statusFile.open(QIODevice::ReadOnly | QIODevice::Text)) {
                while (!statusFile.atEnd()) {
                    const QString l = QString::fromUtf8(statusFile.readLine());
                    if (l.startsWith(QStringLiteral("Uid:"))) {
                        const QStringList p = l.simplified().split(' ');
                        if (p.size() >= 2) pi.uid = static_cast<uid_t>(p[1].toUInt());
                    } else if (l.startsWith(QStringLiteral("VmRSS:"))) {
                        const QStringList p = l.simplified().split(' ');
                        if (p.size() >= 2) pi.rssKb = p[1].toLongLong();
                    } else if (l.startsWith(QStringLiteral("VmSwap:"))) {
                        const QStringList p = l.simplified().split(' ');
                        if (p.size() >= 2) pi.swapKb = p[1].toLongLong();
                    } else if (l.startsWith(QStringLiteral("Threads:"))) {
                        const QStringList p = l.simplified().split(' ');
                        if (p.size() >= 2) pi.threads = std::max(1, p[1].toInt());
                    }
                }
            }
            pi.user = lookupUserName(pi.uid, uidCache_);

            // /proc/<pid>/cmdline
            QFile cmdFile(QStringLiteral("/proc/%1/cmdline").arg(pid));
            if (cmdFile.open(QIODevice::ReadOnly)) {
                QByteArray raw = cmdFile.read(2048);
                if (!raw.isEmpty()) {
                    for (char &ch : raw) {
                        if (ch == '\0') ch = ' ';
                    }
                    pi.cmdline = QString::fromUtf8(raw).trimmed();
                }
            }
            pi.isKernelThread = pi.cmdline.isEmpty() && pi.rssKb == 0 && (pi.ppid == 2 || pi.pid == 2);
            if (pi.cmdline.isEmpty()) pi.cmdline = QStringLiteral("[%1]").arg(pi.comm);

            // /proc/<pid>/io (exact storage I/O when readable by current UID/privileges)
            QFile ioFile(QStringLiteral("/proc/%1/io").arg(pid));
            if (ioFile.open(QIODevice::ReadOnly | QIODevice::Text)) {
                pi.ioReadable = true;
                while (!ioFile.atEnd()) {
                    const QString l = QString::fromUtf8(ioFile.readLine());
                    const QStringList p = l.simplified().split(' ');
                    if (p.size() < 2) continue;
                    if (p[0] == QStringLiteral("read_bytes:")) pi.ioReadBytes = p[1].toULongLong();
                    else if (p[0] == QStringLiteral("write_bytes:")) pi.ioWriteBytes = p[1].toULongLong();
                    else if (p[0] == QStringLiteral("rchar:")) pi.ioRchar = p[1].toULongLong();
                    else if (p[0] == QStringLiteral("wchar:")) pi.ioWchar = p[1].toULongLong();
                }
            }

            // Compute live CPU % and Disk I/O rates against previous sample
            const quint64 curIoBytes = pi.ioReadBytes + pi.ioWriteBytes;
            if (hasPrevSample_ && dtSec > 0.0) {
                auto prevIt = prevProcSamples_.constFind(pid);
                if (prevIt != prevProcSamples_.constEnd() && prevIt->startTicks == pi.startTicks) {
                    if (pi.cpuTicks >= prevIt->cpuTicks) {
                        const double dTicks = static_cast<double>(pi.cpuTicks - prevIt->cpuTicks);
                        pi.cpuPercent = (dTicks / static_cast<double>(clkTck_)) / dtSec * 100.0;
                    }
                    if (pi.ioReadable && prevIt->ioReadable && curIoBytes >= prevIt->ioBytes) {
                        pi.ioBytesPerSec = static_cast<double>(curIoBytes - prevIt->ioBytes) / dtSec;
                    }
                    if (pi.majflt >= prevIt->majflt) {
                        const double dMaj = static_cast<double>(pi.majflt - prevIt->majflt);
                        pi.majfltBytesPerSec = (dMaj * static_cast<double>(pageSize_)) / dtSec;
                    }
                }
            }

            nextSamples.insert(pid, PrevProcSample{pi.startTicks, pi.cpuTicks, curIoBytes, pi.majflt, pi.ioReadable});

            const int idx = procs_.size();
            procs_.append(pi);
            procIndexByPid_.insert(pid, idx);
            childrenByPpid_[pi.ppid].append(pid);
        }

        overview_.totalProcesses = procs_.size();
        prevProcSamples_ = std::move(nextSamples);
        prevWallMs_ = nowMs;
        hasPrevSample_ = true;
    }

    // Aggregates metrics from a list of PIDs into a ServiceItem
    void accumulatePids(ServiceItem &svc, const QList<qint64> &pids) const {
        QSet<qint64> seen;
        qint64 maxUptime = 0;
        bool anyIoReadable = false;
        for (qint64 pid : pids) {
            if (seen.contains(pid)) continue;
            auto it = procIndexByPid_.constFind(pid);
            if (it == procIndexByPid_.constEnd()) continue;
            seen.insert(pid);
            const ProcInfo &p = procs_[it.value()];
            if (svc.primaryPid == 0) {
                svc.primaryPid = pid;
                svc.ownerUid = p.uid;
            }
            svc.pids.append(pid);
            svc.cpuPercent += p.cpuPercent;
            svc.rssKb += p.rssKb;
            svc.swapKb += p.swapKb;
            svc.threads += p.threads;
            maxUptime = std::max(maxUptime, p.uptimeSec);
            if (p.ioReadable) {
                anyIoReadable = true;
                svc.ioReadBytes += p.ioReadBytes;
                svc.ioWriteBytes += p.ioWriteBytes;
                svc.ioBytesPerSec += p.ioBytesPerSec;
            }
            svc.majfltBytes += p.majflt * static_cast<quint64>(pageSize_);
            svc.majfltBytesPerSec += p.majfltBytesPerSec;
        }
        svc.ioReadable = anyIoReadable;
        svc.uptimeSec = maxUptime;
        svc.running = !svc.pids.isEmpty() || svc.oneshotActive;
    }

    // Collects all PIDs belonging to a SysVinit service cleanly (without swallowing user desktop sessions)
    QList<qint64> findSysvServicePids(const QString &svcName) const {
        QList<qint64> matched;
        QSet<qint64> matchedSet;
        auto addPid = [&](qint64 pid) {
            if (pid > 1 && procIndexByPid_.contains(pid) && !matchedSet.contains(pid)) {
                matchedSet.insert(pid);
                matched.append(pid);
            }
        };

        // 1. Check standard pid files
        const QStringList pidCandidates = {
            QStringLiteral("/run/%1.pid").arg(svcName),
            QStringLiteral("/run/%1/%1.pid").arg(svcName),
            QStringLiteral("/var/run/%1.pid").arg(svcName),
            QStringLiteral("/var/run/%1/%1.pid").arg(svcName),
            QStringLiteral("/run/dbus/pid"),
        };
        for (const QString &pf : pidCandidates) {
            if (pf.endsWith(QStringLiteral("/dbus/pid")) && svcName != QStringLiteral("dbus")) continue;
            if (qint64 p = readPidFile(pf); p > 0) addPid(p);
        }

        // 2. Match processes from single-pass snapshot
        const QStringList targets = candidateProcessNames(svcName);
        for (const ProcInfo &p : procs_) {
            if (p.isKernelThread || p.pid <= 1) continue;
            // For system 'dbus' service, only match the system bus (--system or non-user UID)
            if (svcName == QStringLiteral("dbus")) {
                if (p.comm == QStringLiteral("dbus-daemon") &&
                    (p.cmdline.contains(QStringLiteral("--system")) || p.uid < 1000)) {
                    if (!p.cmdline.contains(QStringLiteral("--session"))) addPid(p.pid);
                }
                continue;
            }
            for (const QString &t : targets) {
                if (p.comm == t || (t.size() >= 6 && p.comm.startsWith(t))) {
                    addPid(p.pid);
                    break;
                }
            }
        }

        // 3. Include direct daemon worker children for known multi-process daemons (carefully excluding user sessions)
        if (svcName == QStringLiteral("cups") ||
            svcName == QStringLiteral("postgresql") ||
            svcName == QStringLiteral("mysql") ||
            svcName == QStringLiteral("mariadb") ||
            svcName == QStringLiteral("httpd") ||
            svcName == QStringLiteral("avahi") ||
            svcName == QStringLiteral("docker")) {
            const QList<qint64> roots = matched;
            for (qint64 rootPid : roots) {
                for (qint64 child : childrenByPpid_.value(rootPid)) {
                    addPid(child);
                }
            }
        } else if (svcName == QStringLiteral("xdm")) {
            // Include direct X/Xorg child of sddm, NEVER user session shells/compositors
            const QList<qint64> roots = matched;
            for (qint64 rootPid : roots) {
                for (qint64 child : childrenByPpid_.value(rootPid)) {
                    auto it = procIndexByPid_.constFind(child);
                    if (it != procIndexByPid_.constEnd()) {
                        const QString &c = procs_[it.value()].comm;
                        if (c == QStringLiteral("X") || c == QStringLiteral("Xorg") || c.startsWith(QStringLiteral("sddm"))) {
                            addPid(child);
                        }
                    }
                }
            }
        }

        return matched;
    }

    void buildServiceList() {
        services_.clear();
        QSet<qint64> claimedPids;

        // 1. Scan SysVinit (/etc/rc.d/init.d)
        QHash<QString, QString> rc5Map;
        QDir rc5(RC5_DIR);
        if (rc5.exists()) {
            for (const QString &fn : rc5.entryList(QDir::Files | QDir::NoDotAndDotDot)) {
                if (fn.size() > 3 && fn[0] == 'S' && fn[1].isDigit() && fn[2].isDigit()) {
                    rc5Map.insert(fn.mid(3), fn.left(3));
                }
            }
        }
        QHash<QString, QString> sysinitMap;
        QDir rcsys(RCSYSINIT_DIR);
        if (rcsys.exists()) {
            for (const QString &fn : rcsys.entryList(QDir::Files | QDir::NoDotAndDotDot)) {
                if (fn.size() > 3 && fn[0] == 'S' && fn[1].isDigit() && fn[2].isDigit()) {
                    sysinitMap.insert(fn.mid(3), QStringLiteral("sysinit %1").arg(fn.left(3)));
                }
            }
        }

        // Check live ZRAM & sched_ext status once
        QString zramSwapInfo;
        {
            QFile sf(QStringLiteral("/proc/swaps"));
            if (sf.open(QIODevice::ReadOnly | QIODevice::Text)) {
                while (!sf.atEnd()) {
                    const QString l = QString::fromUtf8(sf.readLine()).simplified();
                    if (l.startsWith(QStringLiteral("/dev/zram"))) {
                        const QStringList p = l.split(' ');
                        if (p.size() >= 4) {
                            zramSwapInfo = QStringLiteral("%1 / %2").arg(formatKb(p[3].toLongLong()), formatKb(p[2].toLongLong()));
                        } else {
                            zramSwapInfo = QStringLiteral("Ativo");
                        }
                        break;
                    }
                }
            }
        }
        bool scxKernelEnabled = false;
        {
            QFile scxf(QStringLiteral("/sys/kernel/sched_ext/state"));
            if (scxf.open(QIODevice::ReadOnly | QIODevice::Text)) {
                scxKernelEnabled = QString::fromUtf8(scxf.readLine()).trimmed() == QStringLiteral("enabled");
            }
        }

        QDir initDir(INITD_DIR);
        if (initDir.exists()) {
            const QFileInfoList scripts = initDir.entryInfoList(QDir::Files | QDir::NoDotAndDotDot, QDir::Name);
            for (const QFileInfo &fi : scripts) {
                const QString name = fi.fileName();
                if (name.endsWith(QStringLiteral(".bak")) ||
                    name.endsWith(QStringLiteral(".orig")) ||
                    name.endsWith(QStringLiteral(".old")) ||
                    name.endsWith(QStringLiteral(".rpmsave")) ||
                    name.endsWith(QStringLiteral(".rpmnew")) ||
                    name.endsWith('~')) {
                    continue;
                }
                const auto perms = fi.permissions();
                if (!(perms & (QFileDevice::ExeOwner | QFileDevice::ExeGroup | QFileDevice::ExeOther))) continue;

                ServiceItem svc;
                svc.key = QStringLiteral("sysv:") + name;
                svc.name = name;
                svc.kind = ServiceKind::SysvInit;
                svc.originLabel = QStringLiteral("SysVinit");
                svc.internalBoot = INTERNAL_BOOT_SCRIPTS.contains(name);
                svc.description = parseInitDescription(fi.absoluteFilePath());
                if (svc.description.isEmpty()) svc.description = QStringLiteral("Servico SysVinit");

                if (rc5Map.contains(name)) {
                    svc.enabledAtBoot = true;
                    svc.bootTag = rc5Map.value(name);
                } else if (sysinitMap.contains(name)) {
                    svc.enabledAtBoot = true;
                    svc.bootTag = sysinitMap.value(name);
                }

                // Oneshot / kernel-state services
                if (name == QStringLiteral("orion-firewall") && QFileInfo::exists(QStringLiteral("/run/orion-firewall.active"))) {
                    svc.oneshotActive = true;
                    svc.activeTag = QStringLiteral("● Ativo (Firewall)");
                } else if (name == QStringLiteral("orion-zram") && !zramSwapInfo.isEmpty()) {
                    svc.oneshotActive = true;
                    svc.activeTag = QStringLiteral("● Ativo (ZRAM)");
                    svc.description += QStringLiteral(" [") + zramSwapInfo + QStringLiteral("]");
                } else if (name == QStringLiteral("orion-scx") && scxKernelEnabled) {
                    svc.oneshotActive = true;
                    svc.activeTag = QStringLiteral("● Ativo (sched_ext)");
                }

                const QList<qint64> pids = findSysvServicePids(name);
                accumulatePids(svc, pids);
                for (qint64 pid : svc.pids) claimedPids.insert(pid);

                svc.installed = svc.running || checkInitScriptInstalled(name, fi.absoluteFilePath());
                services_.append(svc);
            }
        }

        // 2. Auto-discover known running system & session daemons (not covered by SysVinit)
        struct GroupBucket {
            QString key;
            QString name;
            ServiceKind kind;
            QString bootLabel;
            QString description;
            QList<qint64> pids;
        };
        QHash<QString, int> bucketByKey;
        QList<GroupBucket> buckets;

        auto addToBucket = [&](const QString &key, const QString &name, ServiceKind kind,
                               const QString &bootLabel, const QString &desc, qint64 pid) {
            claimedPids.insert(pid);
            auto it = bucketByKey.constFind(key);
            if (it != bucketByKey.constEnd()) {
                buckets[it.value()].pids.append(pid);
            } else {
                bucketByKey.insert(key, buckets.size());
                buckets.append(GroupBucket{key, name, kind, bootLabel, desc, {pid}});
            }
        };

        for (const ProcInfo &p : procs_) {
            if (p.isKernelThread || p.pid <= 1 || claimedPids.contains(p.pid)) continue;

            // User session dbus-daemon
            if (p.comm == QStringLiteral("dbus-daemon") && p.uid == myUid_) {
                addToBucket(QStringLiteral("sess:dbus-session"), QStringLiteral("dbus-session"),
                            ServiceKind::SessionDaemon, QStringLiteral("Sessao"),
                            QStringLiteral("Barramento D-Bus da sessao do usuario"), p.pid);
                continue;
            }

            bool matchedKnown = false;
            for (const KnownDaemonSpec &spec : KNOWN_EXTRA_DAEMONS) {
                const QString mc = QString::fromLatin1(spec.matchComm);
                if (p.comm != mc && !(mc.size() >= 10 && p.comm.startsWith(mc))) continue;
                if (spec.matchCmdlineSub != nullptr &&
                    !p.cmdline.contains(QString::fromLatin1(spec.matchCmdlineSub))) {
                    continue;
                }
                const QString sname = QString::fromLatin1(spec.serviceName);
                const QString pfx = (spec.kind == ServiceKind::SessionDaemon) ? QStringLiteral("sess:") : QStringLiteral("daemon:");
                addToBucket(pfx + sname, sname, spec.kind, QString::fromLatin1(spec.bootLabel),
                            QString::fromLatin1(spec.description), p.pid);
                matchedKnown = true;
                break;
            }
            if (matchedKnown) continue;

            // Dynamic catch-all: any other root/system background daemon (ppid == 1, uid < 1000)
            static const QSet<QString> ignoreRootProcs = {
                QStringLiteral("init"), QStringLiteral("agetty"), QStringLiteral("login"),
                QStringLiteral("dbus-launch"), QStringLiteral("dbus-daemon"),
                QStringLiteral("fusermount3"), QStringLiteral("sh"), QStringLiteral("bash"),
            };
            if (p.ppid == 1 && p.uid < 1000 && !ignoreRootProcs.contains(p.comm)) {
                addToBucket(QStringLiteral("daemon:") + p.comm, p.comm, ServiceKind::SystemDaemon,
                            QStringLiteral("Sistema"),
                            QStringLiteral("Daemon ativo do sistema (%1)").arg(p.user), p.pid);
            }
        }

        for (const GroupBucket &b : buckets) {
            ServiceItem svc;
            svc.key = b.key;
            svc.name = b.name;
            svc.kind = b.kind;
            svc.originLabel = (b.kind == ServiceKind::SessionDaemon)
                                  ? QStringLiteral("Sessao Zenith")
                                  : QStringLiteral("Daemon Sistema");
            svc.description = b.description;
            svc.installed = true;
            svc.enabledAtBoot = true;
            svc.bootTag = b.bootLabel;
            accumulatePids(svc, b.pids);
            services_.append(svc);
        }
    }

    void updateOverviewBar() {
        ovCpuMain_->setText(QStringLiteral("%1%").arg(overview_.cpuPercent, 0, 'f', 1));
        ovCpuSub_->setText(QStringLiteral("%1 nucleos · Load %2").arg(overview_.cpuCores).arg(overview_.loadAvg));

        const double memPct = overview_.memTotalKb > 0
                                  ? (100.0 * static_cast<double>(overview_.memUsedKb) / static_cast<double>(overview_.memTotalKb))
                                  : 0.0;
        ovMemMain_->setText(QStringLiteral("%1 / %2 (%3%)")
                                .arg(formatKb(overview_.memUsedKb), formatKb(overview_.memTotalKb))
                                .arg(memPct, 0, 'f', 0));
        ovMemSub_->setText(QStringLiteral("Swap: %1 / %2")
                               .arg(overview_.swapUsedKb > 0 ? formatKb(overview_.swapUsedKb) : QStringLiteral("0 B"),
                                    overview_.swapTotalKb > 0 ? formatKb(overview_.swapTotalKb) : QStringLiteral("—")));

        const double diskPct = overview_.diskTotalBytes > 0
                                   ? (100.0 * static_cast<double>(overview_.diskUsedBytes) / static_cast<double>(overview_.diskTotalBytes))
                                   : 0.0;
        ovDiskMain_->setText(QStringLiteral("%1 / %2 (%3%)")
                                 .arg(formatBytes(static_cast<double>(overview_.diskUsedBytes)),
                                      formatBytes(static_cast<double>(overview_.diskTotalBytes)))
                                 .arg(diskPct, 0, 'f', 0));
        ovDiskSub_->setText(QStringLiteral("I/O: L %1 · E %2")
                                .arg(formatRate(overview_.diskReadBps), formatRate(overview_.diskWriteBps)));

        int activeSvcs = 0;
        double sumCpu = 0.0;
        qint64 sumRamKb = 0;
        for (const ServiceItem &s : services_) {
            if (s.running) {
                ++activeSvcs;
                sumCpu += s.cpuPercent;
                sumRamKb += s.rssKb;
            }
        }
        ovSvcMain_->setText(QStringLiteral("%1 ativos · %2 procs").arg(activeSvcs).arg(overview_.totalProcesses));
        ovSvcSub_->setText(QStringLiteral("Servicos: CPU %1% · RAM %2")
                               .arg(sumCpu, 0, 'f', 1)
                               .arg(sumRamKb > 0 ? formatKb(sumRamKb) : QStringLiteral("0 B")));
    }

    void refreshAllLive(bool includeDocker) {
        QString keepSvcKey;
        if (const ServiceItem *cur = selectedService()) keepSvcKey = cur->key;
        qint64 keepPid = 0;
        if (const ProcInfo *cp = selectedProcess()) keepPid = cp->pid;

        collectSystemAndProcSnapshot();
        buildServiceList();
        updateOverviewBar();

        populateServicesTable(keepSvcKey);
        if (tabs_->currentIndex() == 1 || includeDocker) {
            populateProcessesTable(keepPid);
        }
        if (includeDocker || tabs_->currentIndex() == 2) {
            reloadDocker();
        }
    }

    // ------------------------------------------------------------------
    // Tab 1: Populate & Sort Services Table
    // ------------------------------------------------------------------
    static double serviceIoSortValue(const ServiceItem &s) {
        if (!s.running) return -1.0;
        if (s.ioReadable) {
            if (s.ioBytesPerSec > 0.0) return 1e15 + s.ioBytesPerSec;
            return static_cast<double>(s.ioReadBytes + s.ioWriteBytes);
        }
        if (s.majfltBytesPerSec > 0.0) return 1e12 + s.majfltBytesPerSec;
        return static_cast<double>(s.majfltBytes);
    }

    static int serviceStatusRank(const ServiceItem &s) {
        if (!s.installed) return 0;
        if (!s.running) return 1;
        if (s.oneshotActive && s.pids.isEmpty()) return 2;
        return 3;
    }

    void populateServicesTable(const QString &overrideSelectKey = {}) {
        QString keepKey = overrideSelectKey;
        if (keepKey.isEmpty()) {
            if (const ServiceItem *cur = selectedService()) keepKey = cur->key;
        }
        const int prevScroll = sysvTable_->verticalScrollBar()->value();

        const QString filter = searchEdit_->text().trimmed().toLower();
        const bool onlyRunning = onlyRunningCheck_->isChecked();
        const bool showInternal = showInternalCheck_->isChecked();

        visibleServices_.clear();
        int runningCount = 0;
        int sysvCount = 0;
        int daemonCount = 0;

        for (int i = 0; i < services_.size(); ++i) {
            const ServiceItem &s = services_[i];
            if (!showInternal && (s.internalBoot || !s.installed)) continue;
            if (onlyRunning && !s.running) continue;
            if (!filter.isEmpty() &&
                !s.name.toLower().contains(filter) &&
                !s.originLabel.toLower().contains(filter) &&
                !s.description.toLower().contains(filter) &&
                !QString::number(s.primaryPid).contains(filter)) {
                continue;
            }
            visibleServices_.append(i);
            if (s.running) ++runningCount;
            if (s.kind == ServiceKind::SysvInit) ++sysvCount;
            else ++daemonCount;
        }

        const int col = svcSortCol_;
        const bool asc = (svcSortOrder_ == Qt::AscendingOrder);
        std::stable_sort(visibleServices_.begin(), visibleServices_.end(), [&](int ia, int ib) {
            const ServiceItem &a = services_[ia];
            const ServiceItem &b = services_[ib];
            auto cmpNum = [&](double va, double vb) -> int {
                if (va < vb) return -1;
                if (va > vb) return 1;
                return QString::compare(a.name, b.name, Qt::CaseInsensitive);
            };
            int cmp = 0;
            switch (col) {
                case 0: cmp = QString::compare(a.name, b.name, Qt::CaseInsensitive); break;
                case 1:
                    cmp = QString::compare(a.originLabel, b.originLabel, Qt::CaseInsensitive);
                    if (cmp == 0) cmp = QString::compare(a.name, b.name, Qt::CaseInsensitive);
                    break;
                case 2:
                    cmp = serviceStatusRank(a) - serviceStatusRank(b);
                    if (cmp == 0) cmp = -QString::compare(a.name, b.name, Qt::CaseInsensitive);
                    break;
                case 3: {
                    const int ba = a.enabledAtBoot ? 1 : 0;
                    const int bb = b.enabledAtBoot ? 1 : 0;
                    cmp = ba - bb;
                    if (cmp == 0) cmp = QString::compare(a.bootTag, b.bootTag, Qt::CaseInsensitive);
                    if (cmp == 0) cmp = QString::compare(a.name, b.name, Qt::CaseInsensitive);
                    break;
                }
                case 4: cmp = cmpNum(static_cast<double>(a.primaryPid), static_cast<double>(b.primaryPid)); break;
                case 5: cmp = cmpNum(a.running ? a.cpuPercent : -1.0, b.running ? b.cpuPercent : -1.0); break;
                case 6: cmp = cmpNum(a.running ? static_cast<double>(a.rssKb) : -1.0, b.running ? static_cast<double>(b.rssKb) : -1.0); break;
                case 7: cmp = cmpNum(serviceIoSortValue(a), serviceIoSortValue(b)); break;
                case 8: cmp = cmpNum(a.running ? static_cast<double>(a.threads) : -1.0, b.running ? static_cast<double>(b.threads) : -1.0); break;
                case 9: cmp = cmpNum(a.running ? static_cast<double>(a.uptimeSec) : -1.0, b.running ? static_cast<double>(b.uptimeSec) : -1.0); break;
                case 10: cmp = QString::compare(a.description, b.description, Qt::CaseInsensitive); break;
                default: cmp = QString::compare(a.name, b.name, Qt::CaseInsensitive); break;
            }
            return asc ? (cmp < 0) : (cmp > 0);
        });

        sysvTable_->blockSignals(true);
        sysvTable_->setRowCount(visibleServices_.size());
        int rowToSelect = -1;

        for (int row = 0; row < visibleServices_.size(); ++row) {
            const ServiceItem &s = services_[visibleServices_[row]];
            if (!keepKey.isEmpty() && s.key == keepKey) rowToSelect = row;

            // Col 0: Servico
            auto *nameItem = new QTableWidgetItem(s.name);
            nameItem->setData(Qt::UserRole + 1, s.key);
            QFont nf = nameItem->font();
            nf.setBold(true);
            nameItem->setFont(nf);

            // Col 1: Origem
            auto *originItem = new QTableWidgetItem(s.originLabel);
            if (s.kind == ServiceKind::SysvInit) originItem->setForeground(QColor(QStringLiteral("#38bdf8")));
            else if (s.kind == ServiceKind::SystemDaemon) originItem->setForeground(QColor(QStringLiteral("#c084fc")));
            else originItem->setForeground(QColor(QStringLiteral("#34d399")));

            // Col 2: Status
            QString stText;
            QColor stColor;
            if (!s.installed) {
                stText = QStringLiteral("✕ Nao instalado");
                stColor = QColor(QStringLiteral("#ef4444"));
            } else if (s.oneshotActive && s.pids.isEmpty()) {
                stText = s.activeTag.isEmpty() ? QStringLiteral("● Ativo") : s.activeTag;
                stColor = QColor(QStringLiteral("#22d3ee"));
            } else if (s.running) {
                stText = QStringLiteral("● Rodando");
                stColor = QColor(QStringLiteral("#00d26a"));
            } else {
                stText = QStringLiteral("○ Parado");
                stColor = QColor(QStringLiteral("#8899aa"));
            }
            auto *statusItem = new QTableWidgetItem(stText);
            statusItem->setForeground(stColor);

            // Col 3: No Boot
            QString bootText;
            if (s.kind == ServiceKind::SysvInit) {
                bootText = s.enabledAtBoot ? QStringLiteral("Sim (%1)").arg(s.bootTag) : QStringLiteral("Nao");
            } else {
                bootText = s.bootTag;
            }
            auto *bootItem = new QTableWidgetItem(bootText);
            bootItem->setForeground(s.enabledAtBoot ? QColor(QStringLiteral("#00bcd4")) : QColor(QStringLiteral("#888888")));

            // Col 4: PID
            QString pidText = QStringLiteral("—");
            if (s.primaryPid > 0) {
                pidText = (s.pids.size() > 1)
                              ? QStringLiteral("%1 (+%2)").arg(s.primaryPid).arg(s.pids.size() - 1)
                              : QString::number(s.primaryPid);
            }
            auto *pidItem = new QTableWidgetItem(pidText);
            pidItem->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
            if (s.pids.size() > 1) {
                QStringList pidStrs;
                for (qint64 p : s.pids) pidStrs.append(QString::number(p));
                pidItem->setToolTip(QStringLiteral("PIDs agrupados (%1): %2").arg(s.pids.size()).arg(pidStrs.join(QStringLiteral(", "))));
            }

            // Col 5: CPU %
            auto *cpuItem = new QTableWidgetItem(
                s.pids.isEmpty() ? QStringLiteral("—") : QStringLiteral("%1%").arg(s.cpuPercent, 0, 'f', 1));
            cpuItem->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
            cpuItem->setForeground(s.pids.isEmpty() ? QColor(QStringLiteral("#7f8c9a")) : cpuColor(s.cpuPercent));

            // Col 6: RAM
            auto *memItem = new QTableWidgetItem(s.rssKb > 0 ? formatKb(s.rssKb) : QStringLiteral("—"));
            memItem->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
            memItem->setForeground(ramColor(s.rssKb));
            if (s.rssKb > 0 && overview_.memTotalKb > 0) {
                const double pct = 100.0 * static_cast<double>(s.rssKb) / static_cast<double>(overview_.memTotalKb);
                memItem->setToolTip(QStringLiteral("RAM RSS: %1 (%2% do sistema)\nSwap: %3")
                                        .arg(formatKb(s.rssKb))
                                        .arg(pct, 0, 'f', 2)
                                        .arg(s.swapKb > 0 ? formatKb(s.swapKb) : QStringLiteral("0 B")));
            }

            // Col 7: HD / I/O
            QString ioText = QStringLiteral("—");
            QString ioTip;
            QColor ioCol(QStringLiteral("#7f8c9a"));
            if (!s.pids.isEmpty()) {
                if (s.ioReadable) {
                    const double totalIo = static_cast<double>(s.ioReadBytes + s.ioWriteBytes);
                    if (s.ioBytesPerSec >= 1.0) {
                        ioText = formatRate(s.ioBytesPerSec);
                    } else if (totalIo > 0.0) {
                        ioText = formatBytes(totalIo);
                    } else {
                        ioText = QStringLiteral("0 B");
                    }
                    ioCol = ioColor(s.ioBytesPerSec, true);
                    ioTip = QStringLiteral("I/O real de disco (/proc/PID/io)\nTaxa atual: %1\nTotal lido: %2\nTotal escrito: %3")
                                .arg(formatRate(s.ioBytesPerSec),
                                     formatBytes(static_cast<double>(s.ioReadBytes), true),
                                     formatBytes(static_cast<double>(s.ioWriteBytes), true));
                } else {
                    if (s.majfltBytesPerSec >= 1.0) {
                        ioText = QStringLiteral("~%1*").arg(formatRate(s.majfltBytesPerSec));
                    } else if (s.majfltBytes > 0) {
                        ioText = QStringLiteral("~%1*").arg(formatBytes(static_cast<double>(s.majfltBytes)));
                    } else {
                        ioText = QStringLiteral("~0 B*");
                    }
                    ioCol = ioColor(s.majfltBytesPerSec, false);
                    ioTip = QStringLiteral("Estimativa via paginas lidas do disco (majflt).\n"
                                           "O kernel Linux restringe /proc/PID/io de processos root a usuarios comuns.");
                }
            }
            auto *ioItem = new QTableWidgetItem(ioText);
            ioItem->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
            ioItem->setForeground(ioCol);
            if (!ioTip.isEmpty()) ioItem->setToolTip(ioTip);

            // Col 8: Threads
            auto *thrItem = new QTableWidgetItem(s.threads > 0 ? QString::number(s.threads) : QStringLiteral("—"));
            thrItem->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);

            // Col 9: Tempo Ativo
            auto *upItem = new QTableWidgetItem(s.uptimeSec > 0 ? formatUptime(s.uptimeSec) : QStringLiteral("—"));
            upItem->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);

            // Col 10: Descricao
            auto *descItem = new QTableWidgetItem(s.description);

            sysvTable_->setItem(row, 0, nameItem);
            sysvTable_->setItem(row, 1, originItem);
            sysvTable_->setItem(row, 2, statusItem);
            sysvTable_->setItem(row, 3, bootItem);
            sysvTable_->setItem(row, 4, pidItem);
            sysvTable_->setItem(row, 5, cpuItem);
            sysvTable_->setItem(row, 6, memItem);
            sysvTable_->setItem(row, 7, ioItem);
            sysvTable_->setItem(row, 8, thrItem);
            sysvTable_->setItem(row, 9, upItem);
            sysvTable_->setItem(row, 10, descItem);
        }

        if (rowToSelect >= 0) sysvTable_->selectRow(rowToSelect);
        sysvTable_->verticalScrollBar()->setValue(prevScroll);
        sysvTable_->blockSignals(false);

        statusLabel_->setText(
            QStringLiteral("Servicos: %1 ativo(s) de %2 exibido(s) (%3 SysVinit · %4 daemons sistema/sessao).")
                .arg(runningCount)
                .arg(visibleServices_.size())
                .arg(sysvCount)
                .arg(daemonCount));
        updateSysvButtons();
    }

    const ServiceItem *selectedService() const {
        const int row = sysvTable_->currentRow();
        if (row < 0 || row >= visibleServices_.size()) return nullptr;
        const int idx = visibleServices_[row];
        if (idx < 0 || idx >= services_.size()) return nullptr;
        return &services_[idx];
    }

    void updateSysvButtons() {
        const ServiceItem *svc = selectedService();
        const bool has = (svc != nullptr && !busy_);
        const bool isSysv = (has && svc->kind == ServiceKind::SysvInit && svc->installed);
        const bool canStopSession = (has && svc->kind == ServiceKind::SessionDaemon && svc->running && svc->ownerUid == myUid_);

        startBtn_->setEnabled(isSysv && !svc->running);
        stopBtn_->setEnabled((isSysv && svc->running) || canStopSession);
        restartBtn_->setEnabled(isSysv);
        reloadBtn_->setEnabled(isSysv && svc->running);
        bootToggleBtn_->setEnabled(isSysv && !svc->internalBoot);
        logsBtn_->setEnabled(has && svc->installed);

        if (svc && svc->kind == ServiceKind::SysvInit) {
            bootToggleBtn_->setText(svc->enabledAtBoot
                                        ? QStringLiteral("Desativar no Boot")
                                        : QStringLiteral("Ativar no Boot"));
        } else {
            bootToggleBtn_->setText(QStringLiteral("Ativar/Desativar no Boot"));
        }
    }

    // ------------------------------------------------------------------
    // Tab 2: Populate & Sort All Processes Table
    // ------------------------------------------------------------------
    static double procIoSortValue(const ProcInfo &p) {
        if (p.ioReadable) {
            if (p.ioBytesPerSec > 0.0) return 1e15 + p.ioBytesPerSec;
            return static_cast<double>(p.ioReadBytes + p.ioWriteBytes);
        }
        if (p.majfltBytesPerSec > 0.0) return 1e12 + p.majfltBytesPerSec;
        return static_cast<double>(p.majflt);
    }

    void populateProcessesTable(qint64 overrideSelectPid = 0) {
        qint64 keepPid = overrideSelectPid;
        if (keepPid == 0) {
            if (const ProcInfo *cp = selectedProcess()) keepPid = cp->pid;
        }
        const int prevScroll = procTable_->verticalScrollBar()->value();

        const QString filter = procSearchEdit_->text().trimmed().toLower();
        const bool onlyMine = procOnlyMineCheck_->isChecked();
        const bool showKernel = procShowKernelCheck_->isChecked();

        visibleProcs_.clear();
        for (int i = 0; i < procs_.size(); ++i) {
            const ProcInfo &p = procs_[i];
            if (!showKernel && p.isKernelThread) continue;
            if (onlyMine && p.uid != myUid_) continue;
            if (!filter.isEmpty() &&
                !p.comm.toLower().contains(filter) &&
                !p.user.toLower().contains(filter) &&
                !p.cmdline.toLower().contains(filter) &&
                !QString::number(p.pid).contains(filter)) {
                continue;
            }
            visibleProcs_.append(i);
        }

        const int col = procSortCol_;
        const bool asc = (procSortOrder_ == Qt::AscendingOrder);
        std::stable_sort(visibleProcs_.begin(), visibleProcs_.end(), [&](int ia, int ib) {
            const ProcInfo &a = procs_[ia];
            const ProcInfo &b = procs_[ib];
            auto cmpNum = [&](double va, double vb) -> int {
                if (va < vb) return -1;
                if (va > vb) return 1;
                return (a.pid < b.pid) ? -1 : (a.pid > b.pid ? 1 : 0);
            };
            int cmp = 0;
            switch (col) {
                case 0: cmp = QString::compare(a.comm, b.comm, Qt::CaseInsensitive); break;
                case 1: cmp = QString::compare(a.user, b.user, Qt::CaseInsensitive); break;
                case 2: cmp = cmpNum(static_cast<double>(a.pid), static_cast<double>(b.pid)); break;
                case 3: cmp = cmpNum(a.cpuPercent, b.cpuPercent); break;
                case 4: cmp = cmpNum(static_cast<double>(a.rssKb), static_cast<double>(b.rssKb)); break;
                case 5: cmp = cmpNum(procIoSortValue(a), procIoSortValue(b)); break;
                case 6: cmp = cmpNum(static_cast<double>(a.threads), static_cast<double>(b.threads)); break;
                case 7: cmp = cmpNum(static_cast<double>(a.uptimeSec), static_cast<double>(b.uptimeSec)); break;
                case 8: cmp = QString::compare(a.cmdline, b.cmdline, Qt::CaseInsensitive); break;
                default: cmp = cmpNum(static_cast<double>(a.rssKb), static_cast<double>(b.rssKb)); break;
            }
            return asc ? (cmp < 0) : (cmp > 0);
        });

        procTable_->blockSignals(true);
        procTable_->setRowCount(visibleProcs_.size());
        int rowToSelect = -1;

        for (int row = 0; row < visibleProcs_.size(); ++row) {
            const ProcInfo &p = procs_[visibleProcs_[row]];
            if (keepPid > 0 && p.pid == keepPid) rowToSelect = row;

            auto *nameItem = new QTableWidgetItem(p.comm);
            nameItem->setData(Qt::UserRole + 1, p.pid);
            QFont nf = nameItem->font();
            nf.setBold(true);
            nameItem->setFont(nf);

            auto *userItem = new QTableWidgetItem(p.user);
            userItem->setForeground(p.uid == myUid_ ? QColor(QStringLiteral("#34d399")) : QColor(QStringLiteral("#9aa7b8")));

            auto *pidItem = new QTableWidgetItem(QString::number(p.pid));
            pidItem->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);

            auto *cpuItem = new QTableWidgetItem(QStringLiteral("%1%").arg(p.cpuPercent, 0, 'f', 1));
            cpuItem->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
            cpuItem->setForeground(cpuColor(p.cpuPercent));

            auto *memItem = new QTableWidgetItem(p.rssKb > 0 ? formatKb(p.rssKb) : QStringLiteral("0 B"));
            memItem->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
            memItem->setForeground(ramColor(p.rssKb));

            QString ioText;
            QString ioTip;
            QColor ioCol;
            if (p.ioReadable) {
                const double tot = static_cast<double>(p.ioReadBytes + p.ioWriteBytes);
                if (p.ioBytesPerSec >= 1.0) ioText = formatRate(p.ioBytesPerSec);
                else if (tot > 0.0) ioText = formatBytes(tot);
                else ioText = QStringLiteral("0 B");
                ioCol = ioColor(p.ioBytesPerSec, true);
                ioTip = QStringLiteral("Taxa disco: %1\nLido disco: %2 | Escrito disco: %3\nE/S total (rchar/wchar): %4 / %5")
                            .arg(formatRate(p.ioBytesPerSec),
                                 formatBytes(static_cast<double>(p.ioReadBytes), true),
                                 formatBytes(static_cast<double>(p.ioWriteBytes), true),
                                 formatBytes(static_cast<double>(p.ioRchar), true),
                                 formatBytes(static_cast<double>(p.ioWchar), true));
            } else {
                const double mfBytes = static_cast<double>(p.majflt) * static_cast<double>(pageSize_);
                if (p.majfltBytesPerSec >= 1.0) ioText = QStringLiteral("~%1*").arg(formatRate(p.majfltBytesPerSec));
                else if (mfBytes > 0.0) ioText = QStringLiteral("~%1*").arg(formatBytes(mfBytes));
                else ioText = QStringLiteral("~0 B*");
                ioCol = ioColor(p.majfltBytesPerSec, false);
                ioTip = QStringLiteral("Estimativa de leitura em disco (majflt). /proc/%1/io requer privilegio root.").arg(p.pid);
            }
            auto *ioItem = new QTableWidgetItem(ioText);
            ioItem->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
            ioItem->setForeground(ioCol);
            ioItem->setToolTip(ioTip);

            auto *thrItem = new QTableWidgetItem(QString::number(p.threads));
            thrItem->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);

            auto *upItem = new QTableWidgetItem(formatUptime(p.uptimeSec));
            upItem->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);

            QString shortCmd = p.cmdline;
            if (shortCmd.size() > 160) shortCmd = shortCmd.left(157) + QStringLiteral("...");
            auto *cmdItem = new QTableWidgetItem(shortCmd);
            cmdItem->setToolTip(p.cmdline);

            procTable_->setItem(row, 0, nameItem);
            procTable_->setItem(row, 1, userItem);
            procTable_->setItem(row, 2, pidItem);
            procTable_->setItem(row, 3, cpuItem);
            procTable_->setItem(row, 4, memItem);
            procTable_->setItem(row, 5, ioItem);
            procTable_->setItem(row, 6, thrItem);
            procTable_->setItem(row, 7, upItem);
            procTable_->setItem(row, 8, cmdItem);
        }

        if (rowToSelect >= 0) procTable_->selectRow(rowToSelect);
        procTable_->verticalScrollBar()->setValue(prevScroll);
        procTable_->blockSignals(false);

        procSummaryLabel_->setText(
            QStringLiteral("Exibindo %1 processo(s) de %2 total.").arg(visibleProcs_.size()).arg(procs_.size()));
        updateProcButtons();
    }

    const ProcInfo *selectedProcess() const {
        const int row = procTable_->currentRow();
        if (row < 0 || row >= visibleProcs_.size()) return nullptr;
        const int idx = visibleProcs_[row];
        if (idx < 0 || idx >= procs_.size()) return nullptr;
        return &procs_[idx];
    }

    void updateProcButtons() {
        const ProcInfo *p = selectedProcess();
        const bool canSignal = (p != nullptr && p->pid > 1 && (p->uid == myUid_ || myUid_ == 0) && p->pid != getpid());
        procTermBtn_->setEnabled(canSignal);
        procKillBtn_->setEnabled(canSignal);
    }

    void signalSelectedProcess(int sig) {
        const ProcInfo *p = selectedProcess();
        if (!p) return;
        const QString sigName = (sig == SIGKILL) ? QStringLiteral("SIGKILL (forcar encerramento)") : QStringLiteral("SIGTERM (encerrar)");
        if (QMessageBox::warning(
                this, QStringLiteral("Confirmar Encerramento"),
                QStringLiteral("Enviar %1 para o processo '%2' (PID %3)?").arg(sigName, p->comm).arg(p->pid),
                QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes) {
            return;
        }
        if (::kill(static_cast<pid_t>(p->pid), sig) == 0) {
            logBox_->appendPlainText(QStringLiteral("==> [%1] enviado para %2 (PID %3)").arg(sigName, p->comm).arg(p->pid));
            QTimer::singleShot(350, this, [this]() { refreshAllLive(false); });
        } else {
            logBox_->appendPlainText(QStringLiteral("ERRO ao enviar sinal para PID %1 (permissao negada ou processo encerrado).").arg(p->pid));
        }
    }

    // ------------------------------------------------------------------
    // Tab 3: Docker Containers + Stats + Sorting
    // ------------------------------------------------------------------
    void reloadDocker() {
        QString keepId;
        if (const DockerContainer *cur = selectedDocker()) keepId = cur->id;

        containers_.clear();
        const QString dockerBin = QStandardPaths::findExecutable(QStringLiteral("docker"));
        if (dockerBin.isEmpty()) {
            dockerStatusLabel_->setText(QStringLiteral("Docker nao instalado neste sistema (quando instalar, seus containers aparecerao aqui)."));
            populateDockerTable();
            return;
        }

        QProcess p;
        p.start(dockerBin, {QStringLiteral("ps"), QStringLiteral("-a"), QStringLiteral("--format"),
                            QStringLiteral("{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Status}}")});
        if (!p.waitForFinished(3000) || p.exitCode() != 0) {
            dockerStatusLabel_->setText(QStringLiteral("Docker instalado, mas daemon parado ou sem permissao de acesso ao socket."));
            populateDockerTable();
            return;
        }

        const QString out = QString::fromUtf8(p.readAllStandardOutput());
        int running = 0;
        QHash<QString, int> idxById;
        for (const QString &line : out.split('\n', Qt::SkipEmptyParts)) {
            const QStringList cols = line.split('\t');
            if (cols.size() < 5) continue;
            DockerContainer c;
            c.id = cols[0];
            c.name = cols[1];
            c.image = cols[2];
            c.status = cols[4];
            c.state = cols[3];
            if (c.state == QStringLiteral("running")) ++running;
            idxById.insert(c.id, containers_.size());
            containers_.append(c);
        }

        // Fetch live CPU/RAM/BlockIO/NetIO for running containers
        if (running > 0) {
            QProcess sp;
            sp.start(dockerBin, {QStringLiteral("stats"), QStringLiteral("--no-stream"), QStringLiteral("--format"),
                                 QStringLiteral("{{.ID}}\t{{.CPUPerc}}\t{{.MemUsage}}\t{{.BlockIO}}\t{{.NetIO}}")});
            if (sp.waitForFinished(3500) && sp.exitCode() == 0) {
                const QString sout = QString::fromUtf8(sp.readAllStandardOutput());
                for (const QString &line : sout.split('\n', Qt::SkipEmptyParts)) {
                    const QStringList cols = line.split('\t');
                    if (cols.size() < 5) continue;
                    auto it = idxById.constFind(cols[0]);
                    if (it == idxById.constEnd()) continue;
                    DockerContainer &c = containers_[it.value()];
                    c.cpuText = cols[1].trimmed();
                    c.cpuPercent = QString(c.cpuText).remove('%').toDouble();
                    c.memText = cols[2].trimmed();
                    c.memBytes = parseDockerSizeToBytes(c.memText.section('/', 0, 0));
                    c.blockIoText = cols[3].trimmed();
                    c.blockIoBytes = parseDockerPairBytes(c.blockIoText);
                    c.netIoText = cols[4].trimmed();
                    c.netIoBytes = parseDockerPairBytes(c.netIoText);
                }
            }
        }

        dockerStatusLabel_->setText(
            QStringLiteral("Docker ativo: %1 container(s) rodando de %2 total.").arg(running).arg(containers_.size()));
        populateDockerTable(keepId);
    }

    void populateDockerTable(const QString &overrideSelectId = {}) {
        QString keepId = overrideSelectId;
        if (keepId.isEmpty()) {
            if (const DockerContainer *cur = selectedDocker()) keepId = cur->id;
        }
        visibleDocker_.clear();
        for (int i = 0; i < containers_.size(); ++i) visibleDocker_.append(i);

        const int col = dockerSortCol_;
        const bool asc = (dockerSortOrder_ == Qt::AscendingOrder);
        std::stable_sort(visibleDocker_.begin(), visibleDocker_.end(), [&](int ia, int ib) {
            const DockerContainer &a = containers_[ia];
            const DockerContainer &b = containers_[ib];
            auto cmpNum = [&](double va, double vb) -> int {
                if (va < vb) return -1;
                if (va > vb) return 1;
                return QString::compare(a.name, b.name, Qt::CaseInsensitive);
            };
            int cmp = 0;
            switch (col) {
                case 0: cmp = QString::compare(a.id, b.id, Qt::CaseInsensitive); break;
                case 1: cmp = QString::compare(a.name, b.name, Qt::CaseInsensitive); break;
                case 2: cmp = QString::compare(a.image, b.image, Qt::CaseInsensitive); break;
                case 3: cmp = cmpNum(a.state == QStringLiteral("running") ? 1 : 0, b.state == QStringLiteral("running") ? 1 : 0); break;
                case 4: cmp = cmpNum(a.cpuPercent, b.cpuPercent); break;
                case 5: cmp = cmpNum(static_cast<double>(a.memBytes), static_cast<double>(b.memBytes)); break;
                case 6: cmp = cmpNum(static_cast<double>(a.blockIoBytes), static_cast<double>(b.blockIoBytes)); break;
                case 7: cmp = cmpNum(static_cast<double>(a.netIoBytes), static_cast<double>(b.netIoBytes)); break;
                case 8: cmp = QString::compare(a.status, b.status, Qt::CaseInsensitive); break;
                default: cmp = QString::compare(a.name, b.name, Qt::CaseInsensitive); break;
            }
            return asc ? (cmp < 0) : (cmp > 0);
        });

        dockerTable_->blockSignals(true);
        dockerTable_->setRowCount(visibleDocker_.size());
        int rowToSelect = -1;

        for (int row = 0; row < visibleDocker_.size(); ++row) {
            const DockerContainer &c = containers_[visibleDocker_[row]];
            if (!keepId.isEmpty() && c.id == keepId) rowToSelect = row;

            auto *idItem = new QTableWidgetItem(c.id);
            idItem->setData(Qt::UserRole + 1, c.id);
            auto *stItem = new QTableWidgetItem(c.state == QStringLiteral("running") ? QStringLiteral("● Rodando") : QStringLiteral("○ ") + c.state);
            stItem->setForeground(c.state == QStringLiteral("running") ? QColor(QStringLiteral("#00d26a")) : QColor(QStringLiteral("#999999")));

            auto *cpuItem = new QTableWidgetItem(c.cpuText);
            cpuItem->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
            if (c.cpuPercent >= 0.0) cpuItem->setForeground(cpuColor(c.cpuPercent));

            auto *memItem = new QTableWidgetItem(c.memText);
            memItem->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
            auto *bioItem = new QTableWidgetItem(c.blockIoText);
            bioItem->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);
            auto *nioItem = new QTableWidgetItem(c.netIoText);
            nioItem->setTextAlignment(Qt::AlignRight | Qt::AlignVCenter);

            dockerTable_->setItem(row, 0, idItem);
            dockerTable_->setItem(row, 1, new QTableWidgetItem(c.name));
            dockerTable_->setItem(row, 2, new QTableWidgetItem(c.image));
            dockerTable_->setItem(row, 3, stItem);
            dockerTable_->setItem(row, 4, cpuItem);
            dockerTable_->setItem(row, 5, memItem);
            dockerTable_->setItem(row, 6, bioItem);
            dockerTable_->setItem(row, 7, nioItem);
            dockerTable_->setItem(row, 8, new QTableWidgetItem(c.status));
        }

        if (rowToSelect >= 0) dockerTable_->selectRow(rowToSelect);
        dockerTable_->blockSignals(false);
        updateDockerButtons();
    }

    const DockerContainer *selectedDocker() const {
        const int row = dockerTable_->currentRow();
        if (row < 0 || row >= visibleDocker_.size()) return nullptr;
        const int idx = visibleDocker_[row];
        if (idx < 0 || idx >= containers_.size()) return nullptr;
        return &containers_[idx];
    }

    void updateDockerButtons() {
        const DockerContainer *c = selectedDocker();
        const bool has = (c != nullptr && !busy_);
        const bool isUp = (c != nullptr && c->state == QStringLiteral("running"));
        dStartBtn_->setEnabled(has && !isUp);
        dStopBtn_->setEnabled(has && isUp);
        dRestartBtn_->setEnabled(has);
        dLogsBtn_->setEnabled(has);
    }

    // ------------------------------------------------------------------
    // Actions (SysVinit, Session Daemons & Docker)
    // ------------------------------------------------------------------
    void runServiceAction(const QString &action) {
        const ServiceItem *svc = selectedService();
        if (!svc) return;

        // Session daemon stop (own UID, no root needed)
        if (svc->kind == ServiceKind::SessionDaemon && action == QStringLiteral("stop")) {
            if (CRITICAL_SERVICES.contains(svc->name)) {
                if (QMessageBox::warning(
                        this, QStringLiteral("Servico de Sessao Critico"),
                        QStringLiteral("Encerrar '%1' pode fechar sua sessao grafica!\nTem certeza?").arg(svc->name),
                        QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes) {
                    return;
                }
            }
            for (qint64 pid : svc->pids) {
                ::kill(static_cast<pid_t>(pid), SIGTERM);
            }
            logBox_->appendPlainText(QStringLiteral("==> [stop] SIGTERM enviado para daemon de sessao '%1'").arg(svc->name));
            QTimer::singleShot(400, this, [this]() { refreshAllLive(false); });
            return;
        }

        if ((action == QStringLiteral("stop") || action == QStringLiteral("disable")) &&
            CRITICAL_SERVICES.contains(svc->name)) {
            if (QMessageBox::warning(
                    this, QStringLiteral("Servico Critico"),
                    QStringLiteral("O servico '%1' e essencial para a sessao grafica ou rede.\nTem certeza que deseja executar '%2'?")
                        .arg(svc->name, action),
                    QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes) {
                return;
            }
        }
        execCtl(action, svc->name);
    }

    void runDockerAction(const QString &action) {
        const DockerContainer *c = selectedDocker();
        if (!c) return;
        execCtl(action, c->name);
    }

    void execCtl(const QString &action, const QString &target) {
        if (busy_) return;
        busy_ = true;
        updateSysvButtons();
        updateDockerButtons();

        logBox_->appendPlainText(QStringLiteral("----------------------------------------"));
        logBox_->appendPlainText(QStringLiteral("==> [%1] %2").arg(action, target));
        statusLabel_->setText(QStringLiteral("Executando %1 em %2...").arg(action, target));

        auto *proc = new QProcess(this);
        proc->setProcessChannelMode(QProcess::MergedChannels);
        connect(proc, &QProcess::readyReadStandardOutput, this, [this, proc]() {
            logBox_->appendPlainText(QString::fromUtf8(proc->readAllStandardOutput()).trimmed());
        });
        connect(proc, &QProcess::finished, this, [this, proc, action, target](int code, QProcess::ExitStatus) {
            proc->deleteLater();
            busy_ = false;
            refreshAllLive(tabs_->currentIndex() == 2 || action.startsWith(QStringLiteral("docker-")));
            if (code == 0) {
                statusLabel_->setText(QStringLiteral("OK: '%1' em '%2' concluido.").arg(action, target));
            } else if (code == 126 || code == 127) {
                statusLabel_->setText(QStringLiteral("Autenticacao Polkit cancelada."));
            } else {
                statusLabel_->setText(QStringLiteral("Aviso: '%1 %2' retornou codigo %3.").arg(action, target).arg(code));
            }
        });

        const QString pkexec = QStandardPaths::findExecutable(QStringLiteral("pkexec"));
        if (!pkexec.isEmpty()) {
            proc->start(pkexec, {CTL_PATH, action, target});
        } else {
            proc->start(CTL_PATH, {action, target});
        }
    }

    // Overview labels
    QLabel *ovCpuMain_ = nullptr;
    QLabel *ovCpuSub_ = nullptr;
    QLabel *ovMemMain_ = nullptr;
    QLabel *ovMemSub_ = nullptr;
    QLabel *ovDiskMain_ = nullptr;
    QLabel *ovDiskSub_ = nullptr;
    QLabel *ovSvcMain_ = nullptr;
    QLabel *ovSvcSub_ = nullptr;

    // Tabs & controls
    QTabWidget *tabs_ = nullptr;
    QCheckBox *autoRefreshCheck_ = nullptr;

    // Tab 1 (Services)
    QLineEdit *searchEdit_ = nullptr;
    QCheckBox *onlyRunningCheck_ = nullptr;
    QCheckBox *showInternalCheck_ = nullptr;
    QTableWidget *sysvTable_ = nullptr;
    QPushButton *startBtn_ = nullptr;
    QPushButton *stopBtn_ = nullptr;
    QPushButton *restartBtn_ = nullptr;
    QPushButton *reloadBtn_ = nullptr;
    QPushButton *bootToggleBtn_ = nullptr;
    QPushButton *logsBtn_ = nullptr;
    int svcSortCol_ = 2; // Status (Active first)
    Qt::SortOrder svcSortOrder_ = Qt::DescendingOrder;

    // Tab 2 (All Processes)
    QLineEdit *procSearchEdit_ = nullptr;
    QCheckBox *procOnlyMineCheck_ = nullptr;
    QCheckBox *procShowKernelCheck_ = nullptr;
    QTableWidget *procTable_ = nullptr;
    QLabel *procSummaryLabel_ = nullptr;
    QPushButton *procTermBtn_ = nullptr;
    QPushButton *procKillBtn_ = nullptr;
    int procSortCol_ = 4; // RAM desc by default
    Qt::SortOrder procSortOrder_ = Qt::DescendingOrder;

    // Tab 3 (Docker)
    QLabel *dockerStatusLabel_ = nullptr;
    QTableWidget *dockerTable_ = nullptr;
    QPushButton *dStartBtn_ = nullptr;
    QPushButton *dStopBtn_ = nullptr;
    QPushButton *dRestartBtn_ = nullptr;
    QPushButton *dLogsBtn_ = nullptr;
    int dockerSortCol_ = 3; // State (running first)
    Qt::SortOrder dockerSortOrder_ = Qt::DescendingOrder;

    // Footer
    QPlainTextEdit *logBox_ = nullptr;
    QLabel *statusLabel_ = nullptr;
    QTimer *refreshTimer_ = nullptr;

    // Live Data & Sampling state
    SysOverview overview_;
    QList<ProcInfo> procs_;
    QHash<qint64, int> procIndexByPid_;
    QHash<qint64, QList<qint64>> childrenByPpid_;
    QHash<uid_t, QString> uidCache_;

    QList<ServiceItem> services_;
    QList<int> visibleServices_;
    QList<int> visibleProcs_;
    QList<DockerContainer> containers_;
    QList<int> visibleDocker_;

    QElapsedTimer wallTimer_;
    qint64 prevWallMs_ = 0;
    bool hasPrevSample_ = false;
    quint64 prevSysCpuTotal_ = 0;
    quint64 prevSysCpuIdle_ = 0;
    quint64 prevDiskReadSec_ = 0;
    quint64 prevDiskWriteSec_ = 0;
    QHash<qint64, PrevProcSample> prevProcSamples_;

    long clkTck_ = 100;
    long pageSize_ = 4096;
    uid_t myUid_ = 1000;
    bool busy_ = false;
};

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);
    app.setApplicationName(QStringLiteral("orion-dash"));
    app.setApplicationDisplayName(QStringLiteral("Orion Service Dashboard"));
    app.setApplicationVersion(QStringLiteral("3.0.0"));

    const QStringList args = app.arguments();
    for (int i = 1; i < args.size(); ++i) {
        if (args[i] == QStringLiteral("--version") || args[i] == QStringLiteral("-v")) {
            QTextStream(stdout) << "orion-dash 3.0.0 (Orion OS 3.0 Zenith)\n";
            return 0;
        }
    }

    OrionDashWindow win;
    win.show();
    return app.exec();
}
