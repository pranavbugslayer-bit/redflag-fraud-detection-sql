-- =====================================================================
-- RedFlag - Fraud Detection Submission
-- Student: Pranav Shekhar
-- Project: The Fraud Files
-- Database: redflag_transactions
-- =====================================================================

USE redflag;

-- ============================================================
-- P1: Velocity Fraud
-- Objective:
-- Detect users performing 30 or more transactions on a single day.
-- Such unusually high transaction velocity may indicate bot activity,
-- account takeover, or automated fraud.
-- ============================================================
SELECT
    user_id,
    DATE(txn_time) AS txn_date,
    COUNT(*) AS transaction_count
FROM transactions
GROUP BY user_id, DATE(txn_time)
HAVING COUNT(*) >= 30
ORDER BY transaction_count DESC;

-- ============================================================
-- P2: Round Amount Clustering
-- Objective:
-- Detect users performing a large number of perfectly round-value
-- transactions (₹100, ₹200, ₹500, ₹1000, ₹2000, ₹5000, ₹10000).
-- Such behaviour is commonly associated with money laundering
-- and structured fund movement.
-- ============================================================
SELECT
    user_id,
    COUNT(*) AS round_transactions
FROM transactions
WHERE amount IN (100,200,500,1000,2000,5000,10000)
GROUP BY user_id
HAVING COUNT(*) >= 15
ORDER BY round_transactions DESC;

-- ============================================================
-- P3: Card Testing
-- Objective:
-- Detect users performing 30 or more very small transactions
-- (less than ₹10) on the same day. Fraudsters often use tiny
-- transactions to test stolen card details before making
-- larger fraudulent purchases.
-- ============================================================
SELECT
    user_id,
    DATE(txn_time) AS txn_date,
    COUNT(*) AS small_transactions
FROM transactions
WHERE amount < 10
GROUP BY user_id, DATE(txn_time)
HAVING COUNT(*) >= 30
ORDER BY small_transactions DESC;

-- ============================================================
-- P4: Failed Transaction Pattern (Simplified)
-- Objective:
-- Detect users with a high number of failed transactions.
-- Multiple failed attempts often indicate card testing,
-- brute-force payment attempts, or automated fraud scripts.
-- ============================================================
SELECT
    user_id,
    COUNT(*) AS failed_transactions
FROM transactions
WHERE status = 'FAILED'
GROUP BY user_id
HAVING COUNT(*) >= 20
ORDER BY failed_transactions DESC;

-- ============================================================
-- P5: Odd Hour Concentration
-- Objective:
-- Detect users whose transaction activity is heavily concentrated
-- between 2 AM and 4 AM. Such behaviour may indicate automated
-- scripts or suspicious account usage.
-- ============================================================
SELECT
    user_id,
    COUNT(*) AS total_transactions,
    SUM(
        CASE
            WHEN HOUR(txn_time) BETWEEN 2 AND 4 THEN 1
            ELSE 0
        END
    ) AS odd_hour_transactions,
    ROUND(
        SUM(
            CASE
                WHEN HOUR(txn_time) BETWEEN 2 AND 4 THEN 1
                ELSE 0
            END
        ) * 100.0 / COUNT(*),
        2
    ) AS odd_hour_percentage
FROM transactions
GROUP BY user_id
HAVING COUNT(*) >= 30
AND (
    SUM(
        CASE
            WHEN HOUR(txn_time) BETWEEN 2 AND 4 THEN 1
            ELSE 0
        END
    ) * 100.0 / COUNT(*)
) >= 80
ORDER BY odd_hour_percentage DESC;

-- ============================================================
-- P6: Mule Accounts (Simplified)
-- Objective:
-- Identify users receiving an unusually high number of CREDIT
-- transactions. Such accounts may be acting as mule accounts
-- used to receive and transfer fraudulent funds.
-- ============================================================
SELECT
    user_id,
    COUNT(*) AS credit_transactions
FROM transactions
WHERE txn_type = 'CREDIT'
GROUP BY user_id
HAVING COUNT(*) >= 8
ORDER BY credit_transactions DESC;

-- ============================================================
-- P7: Refund Abuse
-- Objective:
-- Detect users whose refund transactions account for more than
-- 40% of their total activity, indicating possible refund fraud
-- or chargeback abuse.
-- ============================================================
SELECT
    user_id,
    COUNT(*) AS total_transactions,
    SUM(CASE WHEN txn_type='REFUND' THEN 1 ELSE 0 END) AS refunds,
    ROUND(
        SUM(CASE WHEN txn_type='REFUND' THEN 1 ELSE 0 END)
        *100.0/COUNT(*),2
    ) AS refund_percentage
FROM transactions
GROUP BY user_id
HAVING COUNT(*)>=20
AND ROUND(
        SUM(CASE WHEN txn_type='REFUND' THEN 1 ELSE 0 END)
        *100.0/COUNT(*),2
    ) > 40
ORDER BY refund_percentage DESC;

-- ============================================================
-- P8: Merchant Collusion
-- Objective:
-- Detect merchants where the top five users contribute more than
-- 60% of the total transaction volume, indicating possible
-- collusion or coordinated money laundering.
-- ============================================================
WITH user_volume AS
(
    SELECT
        merchant_id,
        user_id,
        SUM(amount) AS user_volume
    FROM transactions
    GROUP BY merchant_id, user_id
),

ranked_users AS
(
    SELECT
        merchant_id,
        user_id,
        user_volume,
        ROW_NUMBER() OVER
        (
            PARTITION BY merchant_id
            ORDER BY user_volume DESC
        ) AS rn
    FROM user_volume
),

top5 AS
(
    SELECT
        merchant_id,
        SUM(user_volume) AS top5_volume
    FROM ranked_users
    WHERE rn <= 5
    GROUP BY merchant_id
),

merchant_total AS
(
    SELECT
        merchant_id,
        SUM(amount) AS total_volume
    FROM transactions
    GROUP BY merchant_id
)

SELECT
    mt.merchant_id,
    top5.top5_volume,
    mt.total_volume,
    ROUND(top5.top5_volume * 100 / mt.total_volume,2) AS percentage
FROM merchant_total mt
JOIN top5
ON mt.merchant_id = top5.merchant_id
WHERE top5.top5_volume * 1.0 / mt.total_volume > 0.60
ORDER BY percentage DESC;

-- ============================================================
-- P9: Just Under Threshold
-- Objective:
-- Detect users repeatedly transacting exactly ₹9,999 to avoid
-- regulatory reporting thresholds, a common money laundering
-- technique known as structuring.
-- ============================================================
SELECT
    user_id,
    COUNT(*) AS suspicious_transactions
FROM transactions
WHERE amount = 9999.00
GROUP BY user_id
HAVING COUNT(*) >= 10
ORDER BY suspicious_transactions DESC;

-- ============================================================
-- P10: Dormant Then Active
-- Objective:
-- Detect accounts that remain inactive for 90 or more days and
-- suddenly become highly active, indicating possible account
-- takeover or credential compromise.
-- ============================================================
WITH ordered_transactions AS
(
    SELECT
        user_id,
        txn_time,
        LAG(txn_time) OVER
        (
            PARTITION BY user_id
            ORDER BY txn_time
        ) AS previous_time
    FROM transactions
),

dormant_accounts AS
(
    SELECT
        user_id,
        txn_time
    FROM ordered_transactions
    WHERE previous_time IS NOT NULL
    AND TIMESTAMPDIFF(DAY, previous_time, txn_time) >= 90
)

SELECT
    d.user_id,
    COUNT(t.txn_id) AS transactions_after_gap
FROM dormant_accounts d
JOIN transactions t
ON d.user_id = t.user_id
AND t.txn_time > d.txn_time
GROUP BY d.user_id
HAVING COUNT(t.txn_id) >= 15
ORDER BY transactions_after_gap DESC;

-- ============================================================
-- P11: Velocity Spike
-- Objective:
-- Detect users whose busiest month has at least five times the
-- average monthly transaction volume, indicating abnormal
-- behavioural spikes.
-- ============================================================
WITH months AS
(
    SELECT '2024-01' AS month
    UNION ALL SELECT '2024-02'
    UNION ALL SELECT '2024-03'
    UNION ALL SELECT '2024-04'
    UNION ALL SELECT '2024-05'
    UNION ALL SELECT '2024-06'
),

users AS
(
    SELECT DISTINCT user_id
    FROM transactions
),

calendar AS
(
    SELECT
        u.user_id,
        m.month
    FROM users u
    CROSS JOIN months m
),

monthly_transactions AS
(
    SELECT
        c.user_id,
        c.month,
        COUNT(t.txn_id) AS monthly_count
    FROM calendar c
    LEFT JOIN transactions t
    ON c.user_id = t.user_id
    AND DATE_FORMAT(t.txn_time,'%Y-%m') = c.month
    GROUP BY c.user_id,c.month
),

user_stats AS
(
    SELECT
        user_id,
        AVG(monthly_count) AS avg_monthly,
        MAX(monthly_count) AS peak_month
    FROM monthly_transactions
    GROUP BY user_id
)

SELECT
    user_id,
    ROUND(avg_monthly,2) AS average_transactions,
    peak_month
FROM user_stats
WHERE peak_month >= 20
AND peak_month >= 5 * avg_monthly
ORDER BY peak_month DESC;

-- ============================================================
-- P12: Geographic Impossibility
-- Objective:
-- Detect users transacting from different cities within sixty
-- minutes, indicating possible account sharing or compromise.
-- ============================================================
WITH travel_history AS
(
    SELECT
        user_id,
        txn_time,
        city,
        LAG(city) OVER
        (
            PARTITION BY user_id
            ORDER BY txn_time
        ) AS previous_city,
        LAG(txn_time) OVER
        (
            PARTITION BY user_id
            ORDER BY txn_time
        ) AS previous_time
    FROM transactions
)

SELECT DISTINCT
    user_id
FROM travel_history
WHERE previous_city IS NOT NULL
AND city <> previous_city
AND TIMESTAMPDIFF(MINUTE, previous_time, txn_time) <= 60
ORDER BY user_id;