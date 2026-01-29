import json
import os

# Set DEBUG to True to avoid Talisman HTTPS redirects
os.environ['DEBUG'] = 'True'

from app import app, db, User, EmailRecord

# pytest imports moved inside functions or removed for manual run

def client():
    app.config['TESTING'] = True
    app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///:memory:'
    
    with app.test_client() as client:
        with app.app_context():
            db.create_all()
        yield client

def test_health_check(client):
    rv = client.get('/health')
    json_data = rv.get_json()
    assert json_data['status'] == 'healthy'
    assert json_data['model_loaded'] == True

def test_prediction_spam_keywords(client):
    # Test a clear spam message
    data = {
        'subject': 'You have won a lottery!',
        'content': 'Click here to claim your prize immediately. Urgent action required to get your money.'
    }
    rv = client.post('/api/predict', json=data)
    json_data = rv.get_json()
    
    print(f"\nSpam Prediction Result: {json_data}")
    
    assert rv.status_code == 200
    assert 'score' in json_data
    assert json_data['score'] > 50
    assert json_data['risk_level'] in ['Spam', 'Phishing']
    
def test_prediction_safe_email(client):
    # Test a clear safe message
    data = {
        'subject': 'Meeting updates',
        'content': 'Hi team, checking if we can reschedule our meeting to 3 PM. Thanks.'
    }
    rv = client.post('/api/predict', json=data)
    json_data = rv.get_json()
    
    print(f"\nSafe Prediction Result: {json_data}")
    
    assert rv.status_code == 200
    assert json_data['score'] < 50
    assert json_data['risk_level'] == 'Safe'

if __name__ == "__main__":
    # verification via simple python run if pytest not installed
    try:
        import sys
        from app import app
        
        print("Running manual verification...")
        with app.test_client() as c:
            # 1. Health
            resp = c.get('/health')
            print("Health:", resp.get_json())
            
            # 2. Spam
            spam_data = {
                'subject': 'URGENT: Verify your account',
                'content': 'We detected unauthorized access. Click here to reset password immediately.'
            }
            resp = c.post('/api/predict', json=spam_data)
            print("Spam Pred:", resp.get_json())
            
            # 3. Safe
            safe_data = {
                'subject': 'Lunch?',
                'content': 'Hey, want to grab some lunch later?'
            }
            resp = c.post('/api/predict', json=safe_data)
            print("Safe Pred:", resp.get_json())
            
    except Exception as e:
        print(e)
