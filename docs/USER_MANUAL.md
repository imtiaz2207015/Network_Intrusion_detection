# SentinelIQ User Manual

This guide describes the SentinelIQ web interface based on the React frontend (`nids-platform/frontend/src/pages/`).

> **Verification note:** In live testing so far, **login/OTP, Dashboard, and live PortScan detection** have been verified. Other features described below reflect the implemented UI; items marked *requires configuration* depend on external API keys or SMTP credentials in `nids-platform/.env`. Sections 3-10 describe the implemented UI from the source code and were not each tested end to end.

---

## 1. Register, Login, OTP Verification & Google Sign-In

### Register (`/register`)
1. Open `http://localhost:8088/register` (or click **Create one** from the Login page).
2. Enter:
   - **Username:** 3–20 letters, numbers, or `_` (no spaces, `@`, or `.`).
   - **Email:** valid email address.
   - **Password:** at least 8 characters with letters and numbers (an inline strength meter shows **Weak**, **Fair**, **Good**, or **Strong**; a **Show/Hide** toggle reveals typed characters).
3. Click **Create account**.

### Email OTP Verification
- When email verification is enabled, registration (or signing in with an unverified account) opens the **Verify your email** screen.
- Enter the **6-digit numeric code** sent to your email (codes expire in **10 minutes**; pasting all 6 digits is supported).
- Click **Verify** to activate your session. If needed, use **Resend code** (60-second cooldown) or **Use a different email**.
- *Note: Sending verification emails requires configuration (`SMTP_USER` and `SMTP_APP_PASSWORD` in `nids-platform/.env`).*

### Login (`/login`) & Password Reset (`/forgot-password`)
- Sign in with your **Email** and **Password** and click **Sign in**.
- **Google Sign-In:** Both Login and Register display a **Sign in with Google** button when configured (*requires configuration* of `GOOGLE_CLIENT_ID`).
- **Forgot password:** Click **Forgot password?** on `/login` to request a password reset link by email (reset links expire in **15 minutes** per Help FAQ; *requires configuration* of SMTP email).

`TODO: screenshot — Login / OTP verification page`

---

## 2. Dashboard (`/`)

After signing in, SentinelIQ opens the **Overview** dashboard:
1. **Status Banner:** Shows one of three states:
   - **Your network is protected** (sensor online, no unresolved Critical/High alerts in the last hour).
   - **N threat(s) need attention** (unresolved Critical/High alert(s) in the last hour, with a **Review now** link to `/alerts`).
   - **Start your sensor to begin monitoring** (sensor offline, with **Show setup steps**, **Check Sensor Now**, **Settings > My sensor**, and **More Help** actions).
2. **KPI Cards (4 cards):** **Total Alerts**, **Critical Alerts**, **Last Hour**, and **Most Common Alert** (each links to `/alerts` with relevant filters).
3. **Alerts per hour (last 12 hours):** Interactive bar chart showing hourly alert volume.
4. **Recent Alerts:** Lists up to 8 recent alerts. Clicking any row expands plain-English **WHAT HAPPENED**, **WHY IT MATTERS**, **WHAT TO DO**, and an **Explain with AI →** link.
5. **Blocked IPs (compact view):** Shows currently blocked IPs and links to full history in `/analytics` and `/blocked`.

`TODO: screenshot — Dashboard Overview`

---

