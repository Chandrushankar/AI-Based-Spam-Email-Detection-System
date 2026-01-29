# AI-Based Spam Email Detection System (AI-Shield) 🛡️

AI-Shield is a modern, high-performance web application designed to detect spam and phishing emails using Machine Learning (Naive Bayes). It features a sleek, glassmorphic dashboard with real-time analytics, an inline prediction tool, and IMAP integration for syncing real inboxes.

## 🚀 Features

-   **AI Prediction Engine**: Uses Scikit-learn (Naive Bayes) and TF-IDF to classify emails with a confidence score.
-   **Interactive Dashboard**: Real-time stats, threat distribution charts (Chart.js), and activity trends.
-   **Bilingual Support (i18n)**: Fully localized interface in **English** and **Tamil** for global accessibility.
-   **State Persistence**: Automatically remembers your **Theme** (Dark/Light) and **Language** preferences using `localStorage`.
-   **Security First**: Implements Content Security Policy (CSP), secure headers via Flask-Talisman, and password hashing.
-   **Email Management**: Quarantine, mark as spam, or allow emails with automated database logging.
-   **Inbox Sync**: Connect via IMAP (Gmail/Outlook) to analyze unread emails automatically.
-   **Premium UI**: Glassmorphic design with subtle animations and responsive layouts.

## 🛠️ Tech Stack

-   **Backend**: Python, Flask, SQLAlchemy (SQLite)
-   **AI/ML**: Scikit-Learn, NLTK, Pandas, Joblib
-   **Frontend**: HTML5, Vanilla CSS3 (Custom Design), JavaScript (ES6+)
-   **Security**: Flask-Talisman, Werkzeug Security
-   **Deployment**: Docker, Gunicorn

## 📦 Installation & Setup

### Prerequisites
-   Python 3.9+
-   Docker (Optional)

### Local Setup
1.  **Clone the repository**:
    ```bash
    git clone <repository-url>
    cd ai-spam-detection
    ```

2.  **Create a virtual environment**:
    ```bash
    python -m venv venv
    source venv/bin/activate  # Windows: venv\Scripts\activate
    ```

3.  **Install dependencies**:
    ```bash
    pip install -r requirements.txt
    ```

4.  **Configure environment variables**:
    Create a `.env` file based on `.env.example`:
    ```bash
    SECRET_KEY=your_random_secret_key
    DEBUG=True
    ```

5.  **Run the application**:
    ```bash
    python app.py
    ```
    Access the app at `http://127.0.0.1:5000`.

### Docker Setup
Run the entire stack pinned with production settings:
```bash
docker-compose up --build
```

## 🧪 Verification
You can run the built-in verification scripts to ensure the AI and API are working correctly:
```bash
python verify_api.py
python verify_analytics.py
```

## 📁 Project Structure
-   `app.py`: Main Flask application and API endpoints.
-   `mail_scanner.py`: IMAP logic for syncing real emails.
-   `preprocess.py`: Text cleaning and keyword extraction logic.
-   `train_model.py`: Script to train/retrain the Naive Bayes model.
-   `static/`: CSS/JS/Image assets.
-   `templates/`: HTML views.
-   `spam_model.pkl` & `vectorizer.pkl`: Pre-trained ML models.

## ⚖️ License
This project is licensed under the MIT License.
