# AI Phishing Detection Platform (PhishGuard AI)

A robust, beginner-friendly, and resume-focused full-stack cybersecurity web application that detects phishing URLs and malicious email content using rule-based heuristics and security analysis.

---

## 🚀 Features

1. **URL Scanner**:
   - Analyzes URL structure, TLD reputation (`.tk`, `.ml`, `.xyz`, etc.), HTTPS compliance, and IP-based hostnames.
   - Computes granular risk scores (0-100) and actionable safety recommendations.
2. **Email Content Analyzer**:
   - Inspects messages for urgent/threatening language, fake security alerts, credential harvesting requests, and embedded malicious links.
3. **User Authentication & Role-Based Access Control**:
   - Secure JWT-based authentication supporting registration and login.
   - Role separation: **User** (scan URLs/emails, view history) vs **Admin** (manage keyword lists, monitor activity).
4. **Interactive Dashboard**:
   - Real-time scan statistics, historical scan logs, and dynamic threat indicators.
5. **Admin Keyword Management**:
   - Add/remove phishing detection keywords dynamically.

---

## 🛠️ Tech Stack

- **Backend**: Node.js, Express.js
- **Authentication**: JSON Web Tokens (JWT), bcryptjs
- **Data Storage**: Portable JSON-based flat file storage (Zero database installation required!)
- **Frontend**: Modern HTML5, Tailwind CSS v4, FontAwesome icons

---

## 📦 Quick Start Guide

### Prerequisites
- [Node.js](https://nodejs.org/) installed on your machine.

### Installation & Running

1. **Clone or open the project directory**:
   ```bash
   cd c:\Users\odedr\Documents\-AI-Phishing-detection-Platform
   ```

2. **Install dependencies**:
   ```bash
   npm install
   ```

3. **Start the backend server**:
   ```bash
   node server/index.js
   ```
   *The server will start on `http://localhost:5000` and automatically serve the frontend dashboard.*

4. **Access the application**:
   Open your browser and navigate to:
   [http://localhost:5000](http://localhost:5000)

---

## 🔑 Demo Accounts

You can login with the pre-configured demo accounts:

- **Admin Account**:
  - Email: `admin@phishguard.com`
  - Password: `admin123`
  - *Capabilities*: Full access + Phishing Keyword Management.

- **Standard User Account**:
  - Email: `user@phishguard.com`
  - Password: `user123`
  - *Capabilities*: URL scanning, email analysis, and personal scan history.

---

## 📂 Project Structure

```text
-AI-Phishing-detection-Platform/
├── data/
│   ├── keywords.json   # Phishing detection keywords
│   ├── users.json      # Registered users
│   └── scans.json      # Scan history records
├── public/
│   └── index.html      # Frontend dashboard UI
├── server/
│   └── index.js        # Express API & heuristic scanning engine
├── .env                # Environment configuration
├── package.json        # Project dependencies
└── README.md           # Project documentation
```
