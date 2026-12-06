// Copyright (c) 2026 The BTCQ developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/miningwidget.h>

#include <interfaces/node.h>
#include <interfaces/wallet.h>
#include <key_io.h>
#include <outputtype.h>
#include <qt/walletmodel.h>
#include <univalue.h>

#include <QCoreApplication>
#include <QFont>
#include <QGridLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QPushButton>
#include <QSpinBox>
#include <QTimer>
#include <QVBoxLayout>

#include <algorithm>
#include <thread>

namespace {
QString FormatRate(double h)
{
    const char* units[]{"H/s", "kH/s", "MH/s", "GH/s", "TH/s"};
    int i{0};
    while (h >= 1000 && i < 4) {
        h /= 1000;
        ++i;
    }
    return QString::number(h, 'f', i == 0 ? 0 : 2) + " " + units[i];
}

QString RpcErrorText(const UniValue& err)
{
    if (err.isObject() && err.exists("message")) return QString::fromStdString(err["message"].get_str());
    return QString::fromStdString(err.write());
}
} // namespace

MiningWidget::MiningWidget(QWidget* parent) : QFrame(parent)
{
    setFrameShape(QFrame::StyledPanel);
    setFrameShadow(QFrame::Raised);

    auto* title{new QLabel(tr("Mining"))};
    QFont bold{title->font()};
    bold.setBold(true);
    title->setFont(bold);

    m_button = new QPushButton(tr("Start mining"));
    m_button->setCheckable(true);
    m_button->setMinimumWidth(140);
    m_button->setToolTip(tr("Mine BTCQ with this computer's processor"));

    const int cores{std::max(1, int(std::thread::hardware_concurrency()))};
    m_threads = new QSpinBox;
    m_threads->setRange(1, cores);
    m_threads->setValue(std::max(1, cores / 2));
    m_threads->setToolTip(tr("Processor threads to use. More threads mine faster but leave less for other programs."));

    auto* row{new QHBoxLayout};
    row->addWidget(m_button);
    row->addSpacing(12);
    row->addWidget(new QLabel(tr("Threads:")));
    row->addWidget(m_threads);
    row->addStretch(1);

    m_state = new QLabel(tr("Stopped"));
    m_rate = new QLabel(QStringLiteral("–"));
    m_blocks = new QLabel(QStringLiteral("0"));
    auto* grid{new QGridLayout};
    grid->addWidget(new QLabel(tr("Status:")), 0, 0);
    grid->addWidget(m_state, 0, 1);
    grid->addWidget(new QLabel(tr("Hash rate:")), 1, 0);
    grid->addWidget(m_rate, 1, 1);
    grid->addWidget(new QLabel(tr("Blocks found:")), 2, 0);
    grid->addWidget(m_blocks, 2, 1);
    grid->setColumnStretch(1, 1);

    m_error = new QLabel;
    m_error->setWordWrap(true);
    m_error->setStyleSheet(QStringLiteral("color: #d92d20;"));
    m_error->hide();

    auto* note{new QLabel(tr("Rewards go to a new address of this wallet. Mined coins can be spent after 100 blocks."))};
    note->setWordWrap(true);
    QFont small{note->font()};
    small.setPointSizeF(small.pointSizeF() * 0.9);
    note->setFont(small);

    auto* layout{new QVBoxLayout(this)};
    layout->addWidget(title);
    layout->addLayout(row);
    layout->addLayout(grid);
    layout->addWidget(m_error);
    layout->addWidget(note);

    connect(m_button, &QPushButton::clicked, this, &MiningWidget::toggle);
    m_timer = new QTimer(this);
    connect(m_timer, &QTimer::timeout, this, &MiningWidget::refresh);
    // Stop polling the node before it shuts down.
    connect(qApp, &QCoreApplication::aboutToQuit, m_timer, &QTimer::stop);
}

void MiningWidget::setWalletModel(WalletModel* model)
{
    if (m_wallet_model) disconnect(m_wallet_model, nullptr, this, nullptr);
    m_wallet_model = model;
    if (model) {
        // The wallet is being closed: stop calling it.
        connect(model, &WalletModel::unload, this, [this] { m_timer->stop(); m_wallet_model = nullptr; });
        refresh();
        m_timer->start(2000);
    } else {
        m_timer->stop();
    }
}

bool MiningWidget::usable()
{
    if (m_wallet_model && !m_wallet_model->node().shutdownRequested()) return true;
    m_timer->stop();
    return false;
}

QString MiningWidget::mineAddress()
{
    auto dest{m_wallet_model->wallet().getNewDestination(OutputType::MLDSA, "Mining")};
    if (!dest) {
        m_error->setText(tr("Cannot get an address from this wallet: %1").arg(QString::fromStdString(util::ErrorString(dest).original)));
        m_error->show();
        return {};
    }
    return QString::fromStdString(EncodeDestination(*dest));
}

void MiningWidget::toggle()
{
    if (!usable()) return;
    m_error->hide();
    UniValue params(UniValue::VARR);
    if (m_button->isChecked()) {
        const QString address{mineAddress()};
        if (address.isEmpty()) {
            m_button->setChecked(false);
            return;
        }
        params.push_back(true);
        params.push_back(m_threads->value());
        params.push_back(address.toStdString());
    } else {
        params.push_back(false);
    }
    try {
        m_wallet_model->node().executeRpc("setgenerate", params, "");
    } catch (const UniValue& e) {
        m_error->setText(RpcErrorText(e));
        m_error->show();
    } catch (const std::exception& e) {
        m_error->setText(QString::fromStdString(e.what()));
        m_error->show();
    }
    refresh();
}

void MiningWidget::refresh()
{
    if (!usable()) return;
    UniValue st;
    try {
        st = m_wallet_model->node().executeRpc("getgenerate", UniValue(UniValue::VARR), "");
    } catch (...) {
        return;
    }
    const bool running{st["generate"].get_bool()};
    const std::string state{st["state"].get_str()};
    m_button->setChecked(running);
    m_button->setText(running ? tr("Stop mining") : tr("Start mining"));
    m_threads->setEnabled(!running);
    if (running) m_threads->setValue(st["threads"].getInt<int>());
    if (state == "mining") {
        m_state->setText(tr("Mining"));
    } else if (state == "waiting for peers") {
        m_state->setText(tr("Waiting for peers"));
    } else if (state == "waiting for sync") {
        m_state->setText(tr("Waiting for the blockchain to sync"));
    } else {
        m_state->setText(tr("Stopped"));
    }
    m_rate->setText(running ? FormatRate(st["hashespersec"].get_real()) : QStringLiteral("–"));
    m_blocks->setText(QString::number(st["blocks"].getInt<int64_t>()));
}
