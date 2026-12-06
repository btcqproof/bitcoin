// Copyright (c) 2026 The BTCQ developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_MININGWIDGET_H
#define BITCOIN_QT_MININGWIDGET_H

#include <QFrame>
#include <QPointer>
#include <QString>

class WalletModel;
QT_BEGIN_NAMESPACE
class QLabel;
class QPushButton;
class QSpinBox;
class QTimer;
QT_END_NAMESPACE

/**
 * BTCQ: "Mining" box on the overview page. One button starts and stops the node's built-in CPU
 * miner (the setgenerate RPC), paying to a new address of this wallet; it shows the miner's state,
 * hash rate and the blocks it found.
 */
class MiningWidget : public QFrame
{
    Q_OBJECT

public:
    explicit MiningWidget(QWidget* parent = nullptr);
    void setWalletModel(WalletModel* model);

private:
    void toggle();
    void refresh();
    QString mineAddress();
    //! True while the wallet model and the node can still be called; stops the timer otherwise.
    bool usable();

    //! Cleared by Qt when the model is destroyed (wallet closed or the app quitting).
    QPointer<WalletModel> m_wallet_model;
    QPushButton* m_button;
    QSpinBox* m_threads;
    QLabel* m_state;
    QLabel* m_rate;
    QLabel* m_blocks;
    QLabel* m_error;
    QTimer* m_timer;
};

#endif // BITCOIN_QT_MININGWIDGET_H
