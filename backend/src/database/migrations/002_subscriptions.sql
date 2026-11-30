
INSERT INTO subscription_plans
    (plan_code, name, duration_months, price, description)
VALUES
    ('MONTHLY', 'Monthly', 1, 0, 'One month subscription'),
    ('HALF_YEARLY', 'Half-Yearly', 6, 0, 'Six month subscription'),
    ('YEARLY', 'Yearly', 12, 0, 'One year subscription'),
    ('TWO_YEARS', 'Two Years', 24, 0, 'Two year subscription'),
    ('LIFETIME_10Y', 'Lifetime', 120, 0, 'Ten year subscription')
ON CONFLICT (plan_code) DO NOTHING;
