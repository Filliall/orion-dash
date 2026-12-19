#include <QApplication>
#include <QCheckBox>
#include <QColor>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QFont>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QIcon>
#include <QLabel>
#include <QLineEdit>
#include <QMainWindow>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QProcess>
#include <QPushButton>
#include <QSet>
#include <QStandardPaths>
#include <QTabWidget>
#include <QTableWidget>
#include <QTextStream>
#include <QTimer>
#include <QVBoxLayout>
#include <QWidget>

struct SysvService {
    QString name;
    QString description;
    bool running = false;
    bool enabledAtBoot = false;
    QString bootTag;
    qint64 pid = 0;
    QString memText;
    bool internalBoot = false;
};

struct DockerContainer {
    QString id;
    QString name;
    QString image;
    QString status;
    QString state;
};

static const QString INITD_DIR = QStringLiteral("/etc/rc.d/init.d");
static const QString RC5_DIR = QStringLiteral("/etc/rc.d/rc5.d");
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
    QStringLiteral("udev"),
    QStringLiteral("udev_retry"),
    QStringLiteral("alsa"),
    QStringLiteral("alsa-volume"),
    QStringLiteral("functions"),
    QStringLiteral("network-fix"),
    QStringLiteral("orion-dev-links"),
    QStringLiteral("orion-hw"),
    QStringLiteral("orion-live-setup"),
    QStringLiteral("orion-nvidia-boot"),
};

static const QSet<QString> CRITICAL_SERVICES = {
    QStringLiteral("dbus"),
    QStringLiteral("xdm"),
    QStringLiteral("networkmanager"),
    QStringLiteral("network"),
    QStringLiteral("sshd"),
};

static QString formatKb(qint64 kb) {
    if (kb <= 0) return QStringLiteral("—");
    if (kb >= 1024 * 1024) return QString::number(kb / (1024.0 * 1024.0), 'f', 2) + " GiB";
    if (kb >= 1024) return QString::number(kb / 1024.0, 'f', 1) + " MiB";
    return QString::number(kb) + " KiB";
}

static QString readProcRss(qint64 pid) {
    if (pid <= 0) return QStringLiteral("—");
    QFile f(QStringLiteral("/proc/%1/status").arg(pid));
    if (!f.open(QIODevice::ReadOnly | QIODevice::Text)) return QStringLiteral("—");
    while (!f.atEnd()) {
        const QString line = QString::fromUtf8(f.readLine());
        if (line.startsWith(QStringLiteral("VmRSS:"))) {
            const QStringList parts = line.simplified().split(' ');
            if (parts.size() >= 2) {
                return formatKb(parts[1].toLongLong());
            }
        }
    }
    return QStringLiteral("—");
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
    while (!f.atEnd() && lines < 60) {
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
    if (svc == QStringLiteral("bluetooth")) return {QStringLiteral("bluetoothd")};
    if (svc == QStringLiteral("avahi")) return {QStringLiteral("avahi-daemon")};
    if (svc == QStringLiteral("dbus")) return {QStringLiteral("dbus-daemon")};
    if (svc == QStringLiteral("sysklogd")) return {QStringLiteral("syslogd"), QStringLiteral("klogd")};
    if (svc == QStringLiteral("xdm")) return {QStringLiteral("sddm")};
    if (svc == QStringLiteral("postgresql")) return {QStringLiteral("postgres"), QStringLiteral("postmaster")};
    if (svc == QStringLiteral("rabbitmq-server")) return {QStringLiteral("beam.smp"), QStringLiteral("rabbitmq-server")};
    if (svc == QStringLiteral("docker")) return {QStringLiteral("dockerd")};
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
    return {svc};
}

static qint64 findServicePid(const QString &svc) {
    // 1. Tenta arquivos .pid comuns em /run e /var/run
    const QStringList pidCandidates = {
        QStringLiteral("/run/%1.pid").arg(svc),
        QStringLiteral("/run/%1/%1.pid").arg(svc),
        QStringLiteral("/var/run/%1.pid").arg(svc),
        QStringLiteral("/var/run/%1/%1.pid").arg(svc),
        QStringLiteral("/run/dbus/pid"),
    };
    for (const QString &pf : pidCandidates) {
        if (pf.endsWith(QStringLiteral("/dbus/pid")) && svc != QStringLiteral("dbus")) continue;
        if (qint64 p = readPidFile(pf); p > 0) return p;
    }

    // 2. Busca por nome de processo via /proc (rapido e sem fork!)
    const QStringList targets = candidateProcessNames(svc);
    QDir procDir(QStringLiteral("/proc"));
    const QStringList entries = procDir.entryList(QDir::Dirs | QDir::NoDotAndDotDot);
    for (const QString &entry : entries) {
        bool ok = false;
        const qint64 pid = entry.toLongLong(&ok);
        if (!ok || pid <= 1) continue;
        QFile commFile(QStringLiteral("/proc/%1/comm").arg(pid));
        if (!commFile.open(QIODevice::ReadOnly | QIODevice::Text)) continue;
        const QString comm = QString::fromUtf8(commFile.readLine()).trimmed();
        for (const QString &t : targets) {
            if (comm == t || (t.size() >= 6 && comm.startsWith(t))) {
                return pid;
            }
        }
    }
    return 0;
}

static QList<SysvService> scanSysvServices() {
    QList<SysvService> list;
    QDir initDir(INITD_DIR);
    if (!initDir.exists()) return list;

    // Mapa de symlinks habilitados em rc5.d
    QHash<QString, QString> rc5Map;
    QDir rc5(RC5_DIR);
    if (rc5.exists()) {
        for (const QString &fn : rc5.entryList(QDir::Files | QDir::NoDotAndDotDot)) {
            if (fn.size() > 3 && fn[0] == 'S' && fn[1].isDigit() && fn[2].isDigit()) {
                rc5Map.insert(fn.mid(3), fn.left(3));
            }
        }
    }

    // BLFS instala varios bootscripts como 0754 (rwxr-xr-- root:root).
    // QDir::Executable testaria X_OK para o usuario comum e ocultaria esses servicos;
    // por isso verificamos os bits de execucao do arquivo (dono/grupo/outros).
    const QFileInfoList scripts = initDir.entryInfoList(QDir::Files | QDir::NoDotAndDotDot, QDir::Name);
    for (const QFileInfo &fi : scripts) {
        const QString name = fi.fileName();
        if (name.endsWith(QStringLiteral(".bak")) || name.endsWith('~')) continue;
        const auto perms = fi.permissions();
        if (!(perms & (QFileDevice::ExeOwner | QFileDevice::ExeGroup | QFileDevice::ExeOther))) continue;

        SysvService svc;
        svc.name = name;
        svc.internalBoot = INTERNAL_BOOT_SCRIPTS.contains(name);
        svc.description = parseInitDescription(fi.absoluteFilePath());
        if (rc5Map.contains(name)) {
            svc.enabledAtBoot = true;
            svc.bootTag = rc5Map.value(name);
        }
        svc.pid = findServicePid(name);
        svc.running = (svc.pid > 0);
        svc.memText = readProcRss(svc.pid);
        list.append(svc);
    }
    return list;
}

class OrionDashWindow : public QMainWindow {
public:
    explicit OrionDashWindow(QWidget *parent = nullptr) : QMainWindow(parent) {
        setWindowTitle(QStringLiteral("Painel de Servicos Orion — Orion OS"));
        resize(960, 650);

        QIcon appIcon = QIcon::fromTheme(QStringLiteral("orion-logo"));
        if (appIcon.isNull() && QFile::exists(QStringLiteral("/usr/share/pixmaps/orion-logo.png"))) {
            appIcon = QIcon(QStringLiteral("/usr/share/pixmaps/orion-logo.png"));
        }
        if (!appIcon.isNull()) setWindowIcon(appIcon);

        auto *central = new QWidget(this);
        auto *rootLayout = new QVBoxLayout(central);
        rootLayout->setContentsMargins(14, 14, 14, 14);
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
            QStringLiteral("Gerenciamento completo de servicos SysVinit (/etc/rc.d/init.d), inicializacao no boot e containers Docker"),
            central);
        tbox->addWidget(title);
        tbox->addWidget(sub);
        header->addWidget(logo);
        header->addSpacing(8);
        header->addLayout(tbox, 1);

        autoRefreshCheck_ = new QCheckBox(QStringLiteral("Auto-atualizar (10s)"), central);
        autoRefreshCheck_->setChecked(true);
        header->addWidget(autoRefreshCheck_);
        rootLayout->addLayout(header);

        // Abas: SysVinit + Docker
        tabs_ = new QTabWidget(central);
        tabs_->addTab(buildSysvTab(), QIcon::fromTheme(QStringLiteral("preferences-system-services")),
                      QStringLiteral("Servicos SysVinit"));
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
        logBox_->setMaximumHeight(145);
        logBox_->setPlaceholderText(QStringLiteral("Saida dos comandos e logs de servicos..."));
        rootLayout->addWidget(logBox_);

        statusLabel_ = new QLabel(central);
        rootLayout->addWidget(statusLabel_);

        setCentralWidget(central);

        connect(clearLogBtn, &QPushButton::clicked, logBox_, &QPlainTextEdit::clear);

        refreshTimer_ = new QTimer(this);
        refreshTimer_->setInterval(10000);
        connect(refreshTimer_, &QTimer::timeout, this, [this]() {
            if (autoRefreshCheck_->isChecked() && !busy_) {
                reloadSysv();
                if (tabs_->currentIndex() == 1) reloadDocker();
            }
        });
        refreshTimer_->start();

        connect(tabs_, &QTabWidget::currentChanged, this, [this](int idx) {
            if (idx == 0) reloadSysv();
            else reloadDocker();
        });

        reloadSysv();
        reloadDocker();
    }

private:
    QWidget *buildSysvTab() {
        auto *page = new QWidget(this);
        auto *lay = new QVBoxLayout(page);

        auto *filterBar = new QHBoxLayout();
        searchEdit_ = new QLineEdit(page);
        searchEdit_->setPlaceholderText(QStringLiteral("Filtrar servicos (ex: postgresql, rabbitmq, docker, sshd, cups)..."));
        searchEdit_->setClearButtonEnabled(true);
        showInternalCheck_ = new QCheckBox(QStringLiteral("Mostrar scripts internos de boot"), page);
        auto *refreshBtn = new QPushButton(QIcon::fromTheme(QStringLiteral("view-refresh")), QStringLiteral("Atualizar"), page);

        filterBar->addWidget(searchEdit_, 1);
        filterBar->addWidget(showInternalCheck_);
        filterBar->addWidget(refreshBtn);
        lay->addLayout(filterBar);

        sysvTable_ = new QTableWidget(0, 6, page);
        sysvTable_->setHorizontalHeaderLabels({
            QStringLiteral("Servico"),
            QStringLiteral("Status"),
            QStringLiteral("No Boot (rc5.d)"),
            QStringLiteral("PID"),
            QStringLiteral("RAM"),
            QStringLiteral("Descricao"),
        });
        sysvTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
        sysvTable_->setSelectionMode(QAbstractItemView::SingleSelection);
        sysvTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
        sysvTable_->setAlternatingRowColors(true);
        sysvTable_->verticalHeader()->setVisible(false);
        sysvTable_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
        sysvTable_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
        sysvTable_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::ResizeToContents);
        sysvTable_->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
        sysvTable_->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
        sysvTable_->horizontalHeader()->setSectionResizeMode(5, QHeaderView::Stretch);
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

        connect(searchEdit_, &QLineEdit::textChanged, this, [this](const QString &) { populateSysvTable(); });
        connect(showInternalCheck_, &QCheckBox::toggled, this, [this](bool) { populateSysvTable(); });
        connect(refreshBtn, &QPushButton::clicked, this, [this]() { reloadSysv(); });
        connect(sysvTable_, &QTableWidget::currentCellChanged, this, [this](int, int, int, int) { updateSysvButtons(); });

        connect(startBtn_, &QPushButton::clicked, this, [this]() { runSysvAction(QStringLiteral("start")); });
        connect(stopBtn_, &QPushButton::clicked, this, [this]() { runSysvAction(QStringLiteral("stop")); });
        connect(restartBtn_, &QPushButton::clicked, this, [this]() { runSysvAction(QStringLiteral("restart")); });
        connect(reloadBtn_, &QPushButton::clicked, this, [this]() { runSysvAction(QStringLiteral("reload")); });
        connect(logsBtn_, &QPushButton::clicked, this, [this]() { runSysvAction(QStringLiteral("logs")); });
        connect(bootToggleBtn_, &QPushButton::clicked, this, [this]() {
            const SysvService *svc = selectedSysv();
            if (!svc) return;
            runSysvAction(svc->enabledAtBoot ? QStringLiteral("disable") : QStringLiteral("enable"));
        });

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

        dockerTable_ = new QTableWidget(0, 5, page);
        dockerTable_->setHorizontalHeaderLabels({
            QStringLiteral("ID"),
            QStringLiteral("Container"),
            QStringLiteral("Imagem"),
            QStringLiteral("Estado"),
            QStringLiteral("Status"),
        });
        dockerTable_->setSelectionBehavior(QAbstractItemView::SelectRows);
        dockerTable_->setSelectionMode(QAbstractItemView::SingleSelection);
        dockerTable_->setEditTriggers(QAbstractItemView::NoEditTriggers);
        dockerTable_->setAlternatingRowColors(true);
        dockerTable_->verticalHeader()->setVisible(false);
        dockerTable_->horizontalHeader()->setSectionResizeMode(0, QHeaderView::ResizeToContents);
        dockerTable_->horizontalHeader()->setSectionResizeMode(1, QHeaderView::ResizeToContents);
        dockerTable_->horizontalHeader()->setSectionResizeMode(2, QHeaderView::Stretch);
        dockerTable_->horizontalHeader()->setSectionResizeMode(3, QHeaderView::ResizeToContents);
        dockerTable_->horizontalHeader()->setSectionResizeMode(4, QHeaderView::ResizeToContents);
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

        connect(refreshBtn, &QPushButton::clicked, this, [this]() { reloadDocker(); });
        connect(dockerTable_, &QTableWidget::currentCellChanged, this, [this](int, int, int, int) { updateDockerButtons(); });
        connect(dStartBtn_, &QPushButton::clicked, this, [this]() { runDockerAction(QStringLiteral("docker-start")); });
        connect(dStopBtn_, &QPushButton::clicked, this, [this]() { runDockerAction(QStringLiteral("docker-stop")); });
        connect(dRestartBtn_, &QPushButton::clicked, this, [this]() { runDockerAction(QStringLiteral("docker-restart")); });
        connect(dLogsBtn_, &QPushButton::clicked, this, [this]() { runDockerAction(QStringLiteral("docker-logs")); });

        return page;
    }

    void reloadSysv() {
        QString keepName;
        if (const SysvService *cur = selectedSysv()) keepName = cur->name;
        services_ = scanSysvServices();
        populateSysvTable(keepName);
    }

    void populateSysvTable(const QString &selectName = {}) {
        const QString filter = searchEdit_->text().trimmed().toLower();
        const bool showInternal = showInternalCheck_->isChecked();

        sysvTable_->setRowCount(0);
        visibleSysv_.clear();

        int runningCount = 0;
        int totalVisible = 0;
        int rowToSelect = -1;

        for (int i = 0; i < services_.size(); ++i) {
            const SysvService &s = services_[i];
            if (!showInternal && s.internalBoot) continue;
            if (!filter.isEmpty() &&
                !s.name.toLower().contains(filter) &&
                !s.description.toLower().contains(filter)) {
                continue;
            }
            if (s.running) ++runningCount;
            ++totalVisible;
            visibleSysv_.append(i);

            const int row = sysvTable_->rowCount();
            sysvTable_->insertRow(row);
            if (!selectName.isEmpty() && s.name == selectName) rowToSelect = row;

            auto *nameItem = new QTableWidgetItem(s.name);
            QFont nf = nameItem->font();
            nf.setBold(true);
            nameItem->setFont(nf);

            auto *statusItem = new QTableWidgetItem(s.running ? QStringLiteral("● Rodando") : QStringLiteral("○ Parado"));
            statusItem->setForeground(s.running ? QColor(QStringLiteral("#00d26a")) : QColor(QStringLiteral("#999999")));

            auto *bootItem = new QTableWidgetItem(
                s.enabledAtBoot ? QStringLiteral("Sim (%1)").arg(s.bootTag) : QStringLiteral("Nao"));
            bootItem->setForeground(s.enabledAtBoot ? QColor(QStringLiteral("#00bcd4")) : QColor(QStringLiteral("#888888")));

            auto *pidItem = new QTableWidgetItem(s.pid > 0 ? QString::number(s.pid) : QStringLiteral("—"));
            auto *memItem = new QTableWidgetItem(s.memText);
            auto *descItem = new QTableWidgetItem(s.description.isEmpty() ? QStringLiteral("Servico SysVinit") : s.description);

            sysvTable_->setItem(row, 0, nameItem);
            sysvTable_->setItem(row, 1, statusItem);
            sysvTable_->setItem(row, 2, bootItem);
            sysvTable_->setItem(row, 3, pidItem);
            sysvTable_->setItem(row, 4, memItem);
            sysvTable_->setItem(row, 5, descItem);
        }

        if (rowToSelect >= 0) {
            sysvTable_->selectRow(rowToSelect);
        }
        statusLabel_->setText(
            QStringLiteral("SysVinit: %1 rodando de %2 servico(s) exibido(s).").arg(runningCount).arg(totalVisible));
        updateSysvButtons();
    }

    const SysvService *selectedSysv() const {
        int row = sysvTable_->currentRow();
        if (row < 0 || row >= visibleSysv_.size()) return nullptr;
        return &services_[visibleSysv_[row]];
    }

    void updateSysvButtons() {
        const SysvService *svc = selectedSysv();
        const bool has = (svc != nullptr && !busy_);
        startBtn_->setEnabled(has && !svc->running);
        stopBtn_->setEnabled(has && svc->running);
        restartBtn_->setEnabled(has);
        reloadBtn_->setEnabled(has && svc->running);
        bootToggleBtn_->setEnabled(has && !svc->internalBoot);
        logsBtn_->setEnabled(has);
        if (svc) {
            bootToggleBtn_->setText(svc->enabledAtBoot
                                        ? QStringLiteral("Desativar no Boot")
                                        : QStringLiteral("Ativar no Boot"));
        }
    }

    void reloadDocker() {
        dockerTable_->setRowCount(0);
        containers_.clear();

        const QString dockerBin = QStandardPaths::findExecutable(QStringLiteral("docker"));
        if (dockerBin.isEmpty()) {
            dockerStatusLabel_->setText(QStringLiteral("Docker nao instalado neste sistema (quando instalar, seus containers aparecerao aqui)."));
            updateDockerButtons();
            return;
        }

        QProcess p;
        p.start(dockerBin, {QStringLiteral("ps"), QStringLiteral("-a"), QStringLiteral("--format"),
                            QStringLiteral("{{.ID}}\t{{.Names}}\t{{.Image}}\t{{.State}}\t{{.Status}}")});
        if (!p.waitForFinished(3000) || p.exitCode() != 0) {
            dockerStatusLabel_->setText(QStringLiteral("Docker instalado, mas daemon parado ou sem permissao de acesso ao socket."));
            updateDockerButtons();
            return;
        }

        const QString out = QString::fromUtf8(p.readAllStandardOutput());
        int running = 0;
        for (const QString &line : out.split('\n', Qt::SkipEmptyParts)) {
            const QStringList cols = line.split('\t');
            if (cols.size() < 5) continue;
            DockerContainer c{cols[0], cols[1], cols[2], cols[4], cols[3]};
            if (c.state == QStringLiteral("running")) ++running;
            containers_.append(c);

            const int row = dockerTable_->rowCount();
            dockerTable_->insertRow(row);
            dockerTable_->setItem(row, 0, new QTableWidgetItem(c.id));
            dockerTable_->setItem(row, 1, new QTableWidgetItem(c.name));
            dockerTable_->setItem(row, 2, new QTableWidgetItem(c.image));
            auto *stItem = new QTableWidgetItem(c.state == QStringLiteral("running") ? QStringLiteral("● Rodando") : QStringLiteral("○ ") + c.state);
            stItem->setForeground(c.state == QStringLiteral("running") ? QColor(QStringLiteral("#00d26a")) : QColor(QStringLiteral("#999999")));
            dockerTable_->setItem(row, 3, stItem);
            dockerTable_->setItem(row, 4, new QTableWidgetItem(c.status));
        }

        dockerStatusLabel_->setText(
            QStringLiteral("Docker ativo: %1 container(s) rodando de %2 total.").arg(running).arg(containers_.size()));
        updateDockerButtons();
    }

    const DockerContainer *selectedDocker() const {
        int row = dockerTable_->currentRow();
        if (row < 0 || row >= containers_.size()) return nullptr;
        return &containers_[row];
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

    void runSysvAction(const QString &action) {
        const SysvService *svc = selectedSysv();
        if (!svc) return;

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
            reloadSysv();
            if (tabs_->currentIndex() == 1 || action.startsWith(QStringLiteral("docker-"))) {
                reloadDocker();
            }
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

    QTabWidget *tabs_ = nullptr;
    QCheckBox *autoRefreshCheck_ = nullptr;
    QLineEdit *searchEdit_ = nullptr;
    QCheckBox *showInternalCheck_ = nullptr;
    QTableWidget *sysvTable_ = nullptr;
    QPushButton *startBtn_ = nullptr;
    QPushButton *stopBtn_ = nullptr;
    QPushButton *restartBtn_ = nullptr;
    QPushButton *reloadBtn_ = nullptr;
    QPushButton *bootToggleBtn_ = nullptr;
    QPushButton *logsBtn_ = nullptr;

    QLabel *dockerStatusLabel_ = nullptr;
    QTableWidget *dockerTable_ = nullptr;
    QPushButton *dStartBtn_ = nullptr;
    QPushButton *dStopBtn_ = nullptr;
    QPushButton *dRestartBtn_ = nullptr;
    QPushButton *dLogsBtn_ = nullptr;

    QPlainTextEdit *logBox_ = nullptr;
    QLabel *statusLabel_ = nullptr;
    QTimer *refreshTimer_ = nullptr;

    QList<SysvService> services_;
    QList<int> visibleSysv_;
    QList<DockerContainer> containers_;
    bool busy_ = false;
};

int main(int argc, char *argv[]) {
    QApplication app(argc, argv);
    app.setApplicationName(QStringLiteral("orion-dash"));
    app.setApplicationDisplayName(QStringLiteral("Orion Service Dashboard"));
    app.setApplicationVersion(QStringLiteral("2.0.1"));

    const QStringList args = app.arguments();
    for (int i = 1; i < args.size(); ++i) {
        if (args[i] == QStringLiteral("--version") || args[i] == QStringLiteral("-v")) {
            QTextStream(stdout) << "orion-dash 2.0.1 (Orion OS Mintaka)\n";
            return 0;
        }
    }

    OrionDashWindow win;
    win.show();
    return app.exec();
}
