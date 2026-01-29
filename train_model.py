import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.naive_bayes import MultinomialNB
from sklearn.metrics import accuracy_score, classification_report
import joblib
import os
from preprocess import clean_text

def train():
    # 1. Load Dataset
    # Using the SMS Spam Collection dataset as it's a standard text-based spam dataset
    url = "https://raw.githubusercontent.com/justmarkham/pycon-2016-tutorial/master/data/sms.tsv"
    print(f"Loading dataset from {url}...")
    
    try:
        df = pd.read_csv(url, sep='\t', names=['label', 'message'])
    except Exception as e:
        print(f"Error loading dataset: {e}")
        # Fallback to a very small synthetic dataset if network fails
        print("Using fallback synthetic dataset...")
        data = {
            'label': ['ham', 'spam', 'ham', 'spam', 'ham', 'spam'],
            'message': [
                'Hello, how are you today?',
                'WINNER! You have won a prize. Click here now!',
                'Meeting scheduled for tomorrow at 10am.',
                'Get rich quick! Invest in crypto now!',
                'Can you send me the report by EOD?',
                'Urgent: Your account is suspended. Verify now!'
            ]
        }
        df = pd.DataFrame(data)

    # 2. Preprocess Text
    print("Preprocessing text...")
    df['cleaned_message'] = df['message'].apply(clean_text)

    # 3. Feature Extraction
    print("Extracting features using TF-IDF...")
    vectorizer = TfidfVectorizer()
    X = vectorizer.fit_transform(df['cleaned_message'])
    y = df['label'].map({'ham': 0, 'spam': 1})

    # 4. Train Model
    print("Training Multinomial Naive Bayes model...")
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    
    model = MultinomialNB()
    model.fit(X_train, y_train)

    # 5. Evaluate
    y_pred = model.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    print(f"Model Accuracy: {acc:.4f}")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred))

    # 6. Save Artifacts
    print("Saving model and vectorizer...")
    joblib.dump(model, 'spam_model.pkl')
    joblib.dump(vectorizer, 'vectorizer.pkl')
    print("Done!")

if __name__ == "__main__":
    train()
