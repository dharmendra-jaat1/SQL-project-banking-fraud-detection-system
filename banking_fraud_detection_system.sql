-- ============================================================================
-- PROJECT 2: ENTERPRISE BANKING & REAL-TIME FRAUD DETECTION SYSTEM
-- Dialect: PostgreSQL 15+
-- Focus: Financial Ledger Integrity (ACID), Double-Entry Accounting,
--        Velocity Fraud, Impossible Travel Detection, AML Structuring/Smurfing,
--        Statistical Z-Score Anomaly Detection, Triggers & Audit Trails
-- ============================================================================

DROP SCHEMA IF EXISTS banking_fraud CASCADE;
CREATE SCHEMA banking_fraud;
SET search_path TO banking_fraud;

-- ============================================================================
-- SECTION 1: SCHEMA DEFINITION (DDL)
-- ============================================================================

CREATE TABLE branches (
    branch_id       SERIAL PRIMARY KEY,
    branch_code     VARCHAR(15) UNIQUE NOT NULL,
    branch_name     VARCHAR(100) NOT NULL,
    city            VARCHAR(80) NOT NULL,
    country         VARCHAR(60) NOT NULL
);

CREATE TABLE customers (
    customer_id     SERIAL PRIMARY KEY,
    full_name       VARCHAR(120) NOT NULL,
    email           VARCHAR(120) UNIQUE NOT NULL,
    phone           VARCHAR(25) NOT NULL,
    home_country    VARCHAR(60) NOT NULL,
    kyc_status      VARCHAR(20) NOT NULL CHECK (kyc_status IN ('Verified', 'Pending', 'Enhanced_Review', 'Suspended')),
    risk_rating     VARCHAR(15) NOT NULL DEFAULT 'Low' CHECK (risk_rating IN ('Low', 'Medium', 'High')),
    created_at      TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE accounts (
    account_id      SERIAL PRIMARY KEY,
    account_number  VARCHAR(20) UNIQUE NOT NULL,
    customer_id     INT NOT NULL REFERENCES customers(customer_id),
    branch_id       INT NOT NULL REFERENCES branches(branch_id),
    account_type    VARCHAR(20) NOT NULL CHECK (account_type IN ('Checking', 'Savings', 'Business', 'Credit')),
    currency        CHAR(3) NOT NULL DEFAULT 'USD',
    balance         NUMERIC(14, 2) NOT NULL DEFAULT 0.00 CHECK (balance >= -5000.00),
    status          VARCHAR(15) NOT NULL DEFAULT 'Active' CHECK (status IN ('Active', 'Dormant', 'Frozen', 'Closed')),
    opened_date     DATE NOT NULL,
    last_activity_at TIMESTAMP
);

CREATE TABLE merchants (
    merchant_id     SERIAL PRIMARY KEY,
    merchant_name   VARCHAR(120) NOT NULL,
    mcc_code        CHAR(4) NOT NULL, -- Merchant Category Code
    category        VARCHAR(60) NOT NULL,
    country         VARCHAR(60) NOT NULL,
    is_high_risk    BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE transactions (
    txn_id          BIGSERIAL PRIMARY KEY,
    account_id      INT NOT NULL REFERENCES accounts(account_id),
    merchant_id     INT REFERENCES merchants(merchant_id),
    txn_type        VARCHAR(20) NOT NULL CHECK (txn_type IN ('Card_Purchase', 'ATM_Withdrawal', 'Wire_Transfer', 'Cash_Deposit', 'Internal_Transfer')),
    direction       VARCHAR(10) NOT NULL CHECK (direction IN ('DEBIT', 'CREDIT')),
    amount          NUMERIC(14, 2) NOT NULL CHECK (amount > 0),
    txn_timestamp   TIMESTAMP NOT NULL,
    txn_city        VARCHAR(80) NOT NULL,
    txn_country     VARCHAR(60) NOT NULL,
    channel         VARCHAR(20) NOT NULL CHECK (channel IN ('POS', 'Online', 'ATM', 'Branch', 'Mobile_App')),
    status          VARCHAR(15) NOT NULL DEFAULT 'Completed' CHECK (status IN ('Completed', 'Pending', 'Blocked', 'Reversed'))
);

CREATE TABLE fraud_alerts (
    alert_id        SERIAL PRIMARY KEY,
    txn_id          BIGINT NOT NULL REFERENCES transactions(txn_id),
    account_id      INT NOT NULL REFERENCES accounts(account_id),
    rule_triggered  VARCHAR(80) NOT NULL,
    severity        VARCHAR(15) NOT NULL CHECK (severity IN ('Low', 'Medium', 'High', 'Critical')),
    alert_details   TEXT NOT NULL,
    created_at      TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    resolution      VARCHAR(25) NOT NULL DEFAULT 'Open' CHECK (resolution IN ('Open', 'Investigating', 'Confirmed_Fraud', 'False_Positive'))
);

CREATE TABLE audit_logs (
    log_id          BIGSERIAL PRIMARY KEY,
    entity_name     VARCHAR(50) NOT NULL,
    entity_id       BIGINT NOT NULL,
    action_type     VARCHAR(30) NOT NULL,
    performed_by    VARCHAR(80) NOT NULL DEFAULT CURRENT_USER,
    details         JSONB NOT NULL,
    logged_at       TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
);

-- ============================================================================
-- SECTION 2: INDEXING STRATEGY FOR LOW-LATENCY RISK QUERIES
-- ============================================================================

CREATE INDEX idx_txn_account_time    ON transactions (account_id, txn_timestamp DESC);
CREATE INDEX idx_txn_timestamp_type  ON transactions (txn_timestamp DESC, txn_type);
CREATE INDEX idx_txn_merchant        ON transactions (merchant_id) WHERE merchant_id IS NOT NULL;
CREATE INDEX idx_alerts_open_sev     ON fraud_alerts (severity, created_at DESC) WHERE resolution = 'Open';
CREATE INDEX idx_audit_entity        ON audit_logs (entity_name, entity_id);

-- ============================================================================
-- SECTION 3: MASTER DATA & REAL-TIME FRAUD ENGINE SETUP
-- ============================================================================

INSERT INTO branches (branch_code, branch_name, city, country) VALUES
('BR-NYC-01', 'Manhattan Financial Center', 'New York',  'USA'),
('BR-LON-02', 'Canary Wharf Hub',           'London',    'United Kingdom'),
('BR-MUM-03', 'BKC Corporate Branch',       'Mumbai',    'India'),
('BR-SGP-04', 'Marina Bay Private Banking', 'Singapore', 'Singapore');

INSERT INTO customers (full_name, email, phone, home_country, kyc_status, risk_rating) VALUES
('Elena Rostova',    'elena.rostova@bankmail.com',   '+1-212-555-0101', 'USA',            'Verified',        'Low'),
('Marcus Vance',     'marcus.vance@bankmail.com',    '+44-20-7946-0202','United Kingdom', 'Verified',        'Medium'),
('Vikram Malhotra',  'vikram.malhotra@bankmail.com', '+91-22-5550-0303','India',          'Verified',        'Low'),
('Claire Lindqvist', 'claire.lindqvist@bankmail.com','+65-6555-0404',   'Singapore',      'Enhanced_Review', 'High'),
('David Mercer',     'david.mercer@bankmail.com',    '+1-415-555-0505', 'USA',            'Verified',        'Low');

INSERT INTO accounts (account_number, customer_id, branch_id, account_type, currency, balance, status, opened_date, last_activity_at) VALUES
('US1000458901', 1, 1, 'Checking', 'USD',  42500.00, 'Active',  '2022-03-10', '2025-06-15 10:00:00'),
('UK2000781234', 2, 2, 'Checking', 'USD',  18900.00, 'Active',  '2023-01-20', '2025-06-14 14:00:00'),
('IN3000994512', 3, 3, 'Business', 'USD', 115000.00, 'Active',  '2021-07-05', '2025-06-15 09:30:00'),
('SG4000112299', 4, 4, 'Business', 'USD',  84200.00, 'Active',  '2023-11-12', '2025-06-12 16:00:00'),
('US1000883321', 5, 1, 'Savings',  'USD',  26400.00, 'Dormant', '2020-05-18', '2024-09-10 11:00:00');

INSERT INTO merchants (merchant_name, mcc_code, category, country, is_high_risk) VALUES
('Whole Foods Market',     '5411', 'Grocery',          'USA',            FALSE),
('Delta Air Lines',        '4511', 'Airlines',         'USA',            FALSE),
('Tesco Express London',   '5411', 'Grocery',          'United Kingdom', FALSE),
('Apple Store Fifth Ave',  '5732', 'Electronics',      'USA',            FALSE),
('CryptoVault Exchange',   '6051', 'Crypto Exchange',  'Cayman Islands', TRUE),
('Apex Luxury Watches',    '5944', 'Jewelry',          'Switzerland',    TRUE),
('QuickBet Online Casino', '7995', 'Gambling',         'Malta',          TRUE),
('Blue Bottle Coffee',     '5814', 'Dining',           'USA',            FALSE);

-- Register real-time fraud screening trigger & ACID transfer procedure before seeding transactions
-- ============================================================================
-- SECTION 4: REAL-TIME TRIGGER & ACID FUND TRANSFER PROCEDURE
-- ============================================================================

-- Trigger: Automatically flag high-risk merchant spikes or dormant account activity on insert
CREATE OR REPLACE FUNCTION fn_realtime_fraud_screen()
RETURNS TRIGGER AS $$
DECLARE
    v_acct_status   VARCHAR(15);
    v_high_risk     BOOLEAN := FALSE;
BEGIN
    SELECT status INTO v_acct_status
    FROM banking_fraud.accounts
    WHERE account_id = NEW.account_id;

    IF NEW.merchant_id IS NOT NULL THEN
        SELECT is_high_risk INTO v_high_risk
        FROM banking_fraud.merchants
        WHERE merchant_id = NEW.merchant_id;
    END IF;

    -- Rule 1: Activity on a Dormant or Frozen account
    IF v_acct_status IN ('Dormant', 'Frozen') THEN
        INSERT INTO banking_fraud.fraud_alerts (txn_id, account_id, rule_triggered, severity, alert_details)
        VALUES (
            NEW.txn_id,
            NEW.account_id,
            'DORMANT_ACCOUNT_ACTIVITY',
            'Critical',
            FORMAT('Transaction of $%s attempted on %s account via %s in %s.',
                   NEW.amount, v_acct_status, NEW.channel, NEW.txn_city)
        );
    END IF;

    -- Rule 2: High-value transaction ($2,500+) at a high-risk merchant
    IF v_high_risk AND NEW.amount >= 2500.00 THEN
        INSERT INTO banking_fraud.fraud_alerts (txn_id, account_id, rule_triggered, severity, alert_details)
        VALUES (
            NEW.txn_id,
            NEW.account_id,
            'HIGH_RISK_MERCHANT_LARGE_TXN',
            'High',
            FORMAT('Debit of $%s at high-risk merchant (ID %s) in %s.',
                   NEW.amount, NEW.merchant_id, NEW.txn_country)
        );
    END IF;

    -- Immutable Audit Trail Entry for all transactions >= $5,000
    IF NEW.amount >= 5000.00 THEN
        INSERT INTO banking_fraud.audit_logs (entity_name, entity_id, action_type, details)
        VALUES (
            'transactions',
            NEW.txn_id,
            'HIGH_VALUE_TXN_RECORDED',
            jsonb_build_object(
                'account_id', NEW.account_id,
                'amount', NEW.amount,
                'txn_type', NEW.txn_type,
                'country', NEW.txn_country
            )
        );
    END IF;

    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_screen_transaction
AFTER INSERT ON transactions
FOR EACH ROW
EXECUTE FUNCTION fn_realtime_fraud_screen();

-- ACID Stored Procedure: Atomic Double-Entry Internal Fund Transfer with Deadlock Prevention
CREATE OR REPLACE PROCEDURE sp_transfer_funds(
    p_from_account_id INT,
    p_to_account_id   INT,
    p_amount          NUMERIC(14, 2),
    p_city            VARCHAR(80) DEFAULT 'New York',
    p_country         VARCHAR(60) DEFAULT 'USA'
)
LANGUAGE plpgsql AS $$
DECLARE
    v_from_balance NUMERIC(14, 2);
    v_from_status  VARCHAR(15);
    v_to_status    VARCHAR(15);
BEGIN
    IF p_from_account_id = p_to_account_id THEN
        RAISE EXCEPTION 'Source and destination accounts cannot be identical.';
    END IF;

    IF p_amount <= 0 THEN
        RAISE EXCEPTION 'Transfer amount must be strictly positive.';
    END IF;

    -- Lock both accounts in deterministic ID order to prevent deadlocks
    PERFORM 1
    FROM banking_fraud.accounts
    WHERE account_id IN (p_from_account_id, p_to_account_id)
    ORDER BY account_id ASC
    FOR UPDATE;

    SELECT balance, status INTO v_from_balance, v_from_status
    FROM banking_fraud.accounts WHERE account_id = p_from_account_id;

    SELECT status INTO v_to_status
    FROM banking_fraud.accounts WHERE account_id = p_to_account_id;

    IF v_from_status <> 'Active' OR v_to_status <> 'Active' THEN
        RAISE EXCEPTION 'Both accounts must be Active. Source: %, Destination: %', v_from_status, v_to_status;
    END IF;

    IF v_from_balance < p_amount THEN
        RAISE EXCEPTION 'Insufficient funds in account %. Available: %, Requested: %',
            p_from_account_id, v_from_balance, p_amount;
    END IF;

    -- Debit source & credit destination
    UPDATE banking_fraud.accounts
    SET balance = balance - p_amount, last_activity_at = CURRENT_TIMESTAMP
    WHERE account_id = p_from_account_id;

    UPDATE banking_fraud.accounts
    SET balance = balance + p_amount, last_activity_at = CURRENT_TIMESTAMP
    WHERE account_id = p_to_account_id;

    -- Record double-entry ledger legs
    INSERT INTO banking_fraud.transactions (account_id, txn_type, direction, amount, txn_timestamp, txn_city, txn_country, channel, status)
    VALUES
        (p_from_account_id, 'Internal_Transfer', 'DEBIT',  p_amount, CURRENT_TIMESTAMP, p_city, p_country, 'Mobile_App', 'Completed'),
        (p_to_account_id,   'Internal_Transfer', 'CREDIT', p_amount, CURRENT_TIMESTAMP, p_city, p_country, 'Mobile_App', 'Completed');

    -- Record audit log
    INSERT INTO banking_fraud.audit_logs (entity_name, entity_id, action_type, details)
    VALUES (
        'accounts',
        p_from_account_id,
        'INTERNAL_TRANSFER',
        jsonb_build_object('from_account', p_from_account_id, 'to_account', p_to_account_id, 'amount', p_amount)
    );
END;
$$;


-- Seed transactions (automatically screened by trg_screen_transaction)
INSERT INTO transactions (account_id, merchant_id, txn_type, direction, amount, txn_timestamp, txn_city, txn_country, channel, status) VALUES
-- ----------------------------------------------------------------------------
-- Account 1 (Elena Rostova): Normal baseline + SCENARIO A (Impossible Travel & Card Testing Velocity)
-- ----------------------------------------------------------------------------
(1, 8, 'Card_Purchase', 'DEBIT',    14.50, '2025-06-01 08:15:00', 'New York', 'USA',            'POS',    'Completed'),
(1, 1, 'Card_Purchase', 'DEBIT',   142.30, '2025-06-03 18:20:00', 'New York', 'USA',            'POS',    'Completed'),
(1, 8, 'Card_Purchase', 'DEBIT',    18.00, '2025-06-05 09:05:00', 'New York', 'USA',            'POS',    'Completed'),
(1, 1, 'Card_Purchase', 'DEBIT',   165.80, '2025-06-08 17:45:00', 'New York', 'USA',            'POS',    'Completed'),
(1, 2, 'Card_Purchase', 'DEBIT',   420.00, '2025-06-10 12:10:00', 'New York', 'USA',            'Online', 'Completed'),
(1, 1, 'Card_Purchase', 'DEBIT',   128.90, '2025-06-12 19:00:00', 'New York', 'USA',            'POS',    'Completed'),
-- Fraud burst on June 15: POS in New York, then 35 mins later rapid online/POS hits in Zurich & Cayman Islands!
(1, 8, 'Card_Purchase', 'DEBIT',    12.75, '2025-06-15 10:00:00', 'New York', 'USA',            'POS',    'Completed'),
(1, 6, 'Card_Purchase', 'DEBIT',     2.50, '2025-06-15 10:35:00', 'Zurich',   'Switzerland',    'Online', 'Completed'),
(1, 6, 'Card_Purchase', 'DEBIT',  4850.00, '2025-06-15 10:38:00', 'Zurich',   'Switzerland',    'Online', 'Completed'),
(1, 5, 'Card_Purchase', 'DEBIT',  3200.00, '2025-06-15 10:42:00', 'George Town','Cayman Islands','Online','Completed'),

-- ----------------------------------------------------------------------------
-- Account 2 (Marcus Vance): Normal baseline + SCENARIO B (Statistical Spend Spike on High-Risk Merchant)
-- ----------------------------------------------------------------------------
(2, 3, 'Card_Purchase', 'DEBIT',    55.00, '2025-06-01 11:00:00', 'London',   'United Kingdom', 'POS',    'Completed'),
(2, 3, 'Card_Purchase', 'DEBIT',    68.40, '2025-06-04 16:30:00', 'London',   'United Kingdom', 'POS',    'Completed'),
(2, 3, 'Card_Purchase', 'DEBIT',    49.20, '2025-06-07 13:15:00', 'London',   'United Kingdom', 'POS',    'Completed'),
(2, 3, 'Card_Purchase', 'DEBIT',    72.10, '2025-06-10 17:50:00', 'London',   'United Kingdom', 'POS',    'Completed'),
(2, 3, 'Card_Purchase', 'DEBIT',    61.00, '2025-06-12 12:10:00', 'London',   'United Kingdom', 'POS',    'Completed'),
-- Massive Z-score outlier at online casino
(2, 7, 'Card_Purchase', 'DEBIT',  6500.00, '2025-06-14 23:45:00', 'Valletta', 'Malta',          'Online', 'Completed'),

-- ----------------------------------------------------------------------------
-- Account 3 (Vikram Malhotra): Healthy business transactions (Control group)
-- ----------------------------------------------------------------------------
(3, 4, 'Card_Purchase', 'DEBIT',  2400.00, '2025-06-02 10:30:00', 'Mumbai',   'India',          'Online', 'Completed'),
(3, 2, 'Card_Purchase', 'DEBIT',  1850.00, '2025-06-06 14:20:00', 'Mumbai',   'India',          'Online', 'Completed'),
(3, 4, 'Card_Purchase', 'DEBIT',  2100.00, '2025-06-11 11:00:00', 'Mumbai',   'India',          'Online', 'Completed'),

-- ----------------------------------------------------------------------------
-- Account 4 (Claire Lindqvist): SCENARIO C (AML Structuring / Smurfing just under $10,000 threshold)
-- ----------------------------------------------------------------------------
(4, NULL, 'Cash_Deposit', 'CREDIT', 4800.00, '2025-06-12 09:15:00', 'Singapore', 'Singapore', 'Branch', 'Completed'),
(4, NULL, 'Cash_Deposit', 'CREDIT', 4900.00, '2025-06-12 13:40:00', 'Singapore', 'Singapore', 'Branch', 'Completed'),
(4, NULL, 'Cash_Deposit', 'CREDIT', 4750.00, '2025-06-13 10:05:00', 'Singapore', 'Singapore', 'Branch', 'Completed'),
(4, NULL, 'Wire_Transfer','DEBIT', 14200.00, '2025-06-13 15:30:00', 'Singapore', 'Singapore', 'Mobile_App', 'Completed'),

-- ----------------------------------------------------------------------------
-- Account 5 (David Mercer): SCENARIO D (Dormant Account Sudden High-Value Drainage)
-- ----------------------------------------------------------------------------
(5, NULL, 'ATM_Withdrawal', 'DEBIT', 1500.00, '2025-06-15 02:15:00', 'Miami', 'USA', 'ATM', 'Completed'),
(5, NULL, 'Wire_Transfer',  'DEBIT', 9800.00, '2025-06-15 02:28:00', 'Miami', 'USA', 'Mobile_App', 'Completed');

-- ============================================================================
-- SECTION 5: FRAUD DETECTION & AML COMPLIANCE ANALYTICAL QUERIES
-- ============================================================================

-- ----------------------------------------------------------------------------
-- QUERY 1: Impossible Travel Detection (Cross-Border Transactions < 4 Hours Apart)
-- Techniques: LAG Window Function, Interval Arithmetic
-- ----------------------------------------------------------------------------
WITH ordered_txns AS (
    SELECT
        t.txn_id,
        t.account_id,
        a.account_number,
        c.full_name,
        t.txn_timestamp,
        t.txn_city,
        t.txn_country,
        t.amount,
        LAG(t.txn_country)   OVER (PARTITION BY t.account_id ORDER BY t.txn_timestamp) AS prev_country,
        LAG(t.txn_city)      OVER (PARTITION BY t.account_id ORDER BY t.txn_timestamp) AS prev_city,
        LAG(t.txn_timestamp) OVER (PARTITION BY t.account_id ORDER BY t.txn_timestamp) AS prev_timestamp
    FROM transactions t
    JOIN accounts a  ON a.account_id = t.account_id
    JOIN customers c ON c.customer_id = a.customer_id
    WHERE t.direction = 'DEBIT'
)
SELECT
    txn_id,
    account_number,
    full_name,
    prev_city || ', ' || prev_country AS previous_location,
    txn_city  || ', ' || txn_country  AS current_location,
    ROUND(EXTRACT(EPOCH FROM (txn_timestamp - prev_timestamp)) / 60.0, 1) AS minutes_elapsed,
    amount AS suspicious_amount
FROM ordered_txns
WHERE prev_country IS NOT NULL
  AND txn_country <> prev_country
  AND (txn_timestamp - prev_timestamp) < INTERVAL '4 hours'
ORDER BY txn_timestamp DESC;

-- ----------------------------------------------------------------------------
-- QUERY 2: High-Velocity Card Testing / Rapid Burst Detection (Rolling 1-Hour Window)
-- Techniques: RANGE BETWEEN INTERVAL Frame Clause
-- ----------------------------------------------------------------------------
WITH rolling_velocity AS (
    SELECT
        t.txn_id,
        t.account_id,
        a.account_number,
        c.full_name,
        t.txn_timestamp,
        t.amount,
        COUNT(*) OVER (
            PARTITION BY t.account_id
            ORDER BY t.txn_timestamp
            RANGE BETWEEN INTERVAL '1 hour' PRECEDING AND CURRENT ROW
        ) AS txns_in_last_1hr,
        SUM(t.amount) OVER (
            PARTITION BY t.account_id
            ORDER BY t.txn_timestamp
            RANGE BETWEEN INTERVAL '1 hour' PRECEDING AND CURRENT ROW
        ) AS spend_in_last_1hr,
        MIN(t.amount) OVER (
            PARTITION BY t.account_id
            ORDER BY t.txn_timestamp
            RANGE BETWEEN INTERVAL '1 hour' PRECEDING AND CURRENT ROW
        ) AS min_txn_in_window
    FROM transactions t
    JOIN accounts a  ON a.account_id = t.account_id
    JOIN customers c ON c.customer_id = a.customer_id
    WHERE t.direction = 'DEBIT'
)
SELECT
    account_number,
    full_name,
    txn_id,
    txn_timestamp,
    amount,
    txns_in_last_1hr,
    spend_in_last_1hr,
    CASE
        WHEN min_txn_in_window <= 5.00 AND spend_in_last_1hr >= 2000.00
        THEN 'Card-Testing Micro-Txn + Large Drain'
        ELSE 'High-Frequency Spend Velocity'
    END AS velocity_pattern
FROM rolling_velocity
WHERE txns_in_last_1hr >= 3
   OR spend_in_last_1hr >= 5000.00
ORDER BY txn_timestamp DESC;

-- ----------------------------------------------------------------------------
-- QUERY 3: AML Structuring / Smurfing Detection (Sub-$10k Deposits Summing >= $10k in 48h)
-- Techniques: Rolling Time-Range Window for Regulatory Compliance (CTR Evasion)
-- ----------------------------------------------------------------------------
WITH cash_deposit_windows AS (
    SELECT
        t.txn_id,
        t.account_id,
        a.account_number,
        c.full_name,
        c.risk_rating,
        t.txn_timestamp,
        t.amount,
        COUNT(*) OVER (
            PARTITION BY t.account_id
            ORDER BY t.txn_timestamp
            RANGE BETWEEN INTERVAL '48 hours' PRECEDING AND CURRENT ROW
        ) AS sub_threshold_deposit_count,
        SUM(t.amount) OVER (
            PARTITION BY t.account_id
            ORDER BY t.txn_timestamp
            RANGE BETWEEN INTERVAL '48 hours' PRECEDING AND CURRENT ROW
        ) AS rolling_48h_cash_total
    FROM transactions t
    JOIN accounts a  ON a.account_id = t.account_id
    JOIN customers c ON c.customer_id = a.customer_id
    WHERE t.txn_type = 'Cash_Deposit'
      AND t.amount BETWEEN 3000.00 AND 9999.99 -- Classic structuring band below $10k CTR threshold
)
SELECT
    account_number,
    full_name,
    risk_rating,
    txn_id,
    txn_timestamp,
    amount AS deposit_amount,
    sub_threshold_deposit_count,
    rolling_48h_cash_total,
    'Potential AML Structuring (SAR Review Required)' AS compliance_flag
FROM cash_deposit_windows
WHERE sub_threshold_deposit_count >= 2
  AND rolling_48h_cash_total >= 10000.00
ORDER BY rolling_48h_cash_total DESC;

-- ----------------------------------------------------------------------------
-- QUERY 4: Statistical Spending Anomaly Detection (Per-Account Z-Score Analysis)
-- Techniques: Leave-One-Out / Historical Baseline AVG & STDDEV Window Functions
-- ----------------------------------------------------------------------------
WITH account_baseline AS (
    SELECT
        t.txn_id,
        t.account_id,
        a.account_number,
        c.full_name,
        m.merchant_name,
        m.is_high_risk,
        t.txn_timestamp,
        t.amount,
        -- Compute mean & stddev over PRIOR transactions for unbiased anomaly scoring
        COUNT(*) OVER (
            PARTITION BY t.account_id
            ORDER BY t.txn_timestamp
            ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING
        ) AS prior_txn_count,
        AVG(t.amount) OVER (
            PARTITION BY t.account_id
            ORDER BY t.txn_timestamp
            ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING
        ) AS historical_avg,
        STDDEV_SAMP(t.amount) OVER (
            PARTITION BY t.account_id
            ORDER BY t.txn_timestamp
            ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING
        ) AS historical_stddev
    FROM transactions t
    JOIN accounts a       ON a.account_id = t.account_id
    JOIN customers c      ON c.customer_id = a.customer_id
    LEFT JOIN merchants m ON m.merchant_id = t.merchant_id
    WHERE t.direction = 'DEBIT'
)
SELECT
    account_number,
    full_name,
    txn_id,
    txn_timestamp,
    COALESCE(merchant_name, 'Non-Merchant Transfer') AS merchant_name,
    is_high_risk,
    amount,
    ROUND(historical_avg, 2) AS prior_avg_spend,
    ROUND((amount - historical_avg) / NULLIF(historical_stddev, 0), 2) AS z_score
FROM account_baseline
WHERE prior_txn_count >= 4
  AND historical_stddev > 0
  AND ((amount - historical_avg) / historical_stddev) >= 3.0
ORDER BY z_score DESC;

-- ----------------------------------------------------------------------------
-- QUERY 5: Executive Risk Scorecard View (Account-Level Composite Fraud Exposure)
-- Techniques: Multi-CTE Scoring Engine combining behavioral & structural signals
-- ----------------------------------------------------------------------------
CREATE OR REPLACE VIEW vw_account_risk_scorecard AS
WITH debit_metrics AS (
    SELECT
        t.account_id,
        COUNT(*) AS total_debits,
        SUM(t.amount) AS total_debit_volume,
        COUNT(*) FILTER (WHERE m.is_high_risk = TRUE) AS high_risk_merchant_txns,
        COUNT(DISTINCT t.txn_country) AS distinct_countries_transacted,
        COUNT(*) FILTER (WHERE EXTRACT(HOUR FROM t.txn_timestamp) BETWEEN 0 AND 4) AS late_night_txns
    FROM transactions t
    LEFT JOIN merchants m ON m.merchant_id = t.merchant_id
    WHERE t.direction = 'DEBIT'
    GROUP BY t.account_id
),
alert_counts AS (
    SELECT account_id, COUNT(*) AS open_alerts
    FROM fraud_alerts
    WHERE resolution IN ('Open', 'Investigating')
    GROUP BY account_id
)
SELECT
    a.account_number,
    c.full_name,
    a.status AS account_status,
    c.kyc_status,
    a.balance,
    COALESCE(dm.total_debits, 0) AS total_debits,
    COALESCE(dm.total_debit_volume, 0) AS total_debit_volume,
    COALESCE(dm.high_risk_merchant_txns, 0) AS high_risk_merchant_txns,
    COALESCE(dm.distinct_countries_transacted, 0) AS distinct_countries,
    COALESCE(ac.open_alerts, 0) AS open_alerts,
    (
        (CASE WHEN a.status = 'Dormant' THEN 35 ELSE 0 END)
      + (CASE WHEN c.risk_rating = 'High' THEN 25 WHEN c.risk_rating = 'Medium' THEN 10 ELSE 0 END)
      + (COALESCE(dm.high_risk_merchant_txns, 0) * 15)
      + (GREATEST(COALESCE(dm.distinct_countries_transacted, 0) - 1, 0) * 20)
      + (COALESCE(dm.late_night_txns, 0) * 10)
    ) AS composite_risk_score
FROM accounts a
JOIN customers c        ON c.customer_id = a.customer_id
LEFT JOIN debit_metrics dm ON dm.account_id = a.account_id
LEFT JOIN alert_counts ac  ON ac.account_id = a.account_id;

-- View final ranked risk dashboard
SELECT
    account_number,
    full_name,
    account_status,
    kyc_status,
    total_debit_volume,
    high_risk_merchant_txns,
    distinct_countries,
    composite_risk_score,
    CASE
        WHEN composite_risk_score >= 60 THEN 'CRITICAL - Freeze & Investigate'
        WHEN composite_risk_score >= 30 THEN 'ELEVATED - Analyst Review'
        ELSE 'NORMAL - Standard Monitoring'
    END AS recommended_action
FROM vw_account_risk_scorecard
ORDER BY composite_risk_score DESC;

-- ----------------------------------------------------------------------------
-- QUERY 6: Inspect Real-Time Trigger Outputs (Auto-Flagged Alerts & Audit Logs)
-- ----------------------------------------------------------------------------
SELECT
    fa.alert_id,
    a.account_number,
    c.full_name,
    fa.rule_triggered,
    fa.severity,
    fa.alert_details,
    fa.resolution
FROM fraud_alerts fa
JOIN accounts a  ON a.account_id = fa.account_id
JOIN customers c ON c.customer_id = a.customer_id
ORDER BY fa.alert_id;

SELECT
    log_id,
    entity_name,
    entity_id,
    action_type,
    details,
    logged_at
FROM audit_logs
ORDER BY log_id;

-- Optional Demo: Test ACID Internal Fund Transfer Procedure
-- CALL sp_transfer_funds(1, 2, 1250.00, 'New York', 'USA');
