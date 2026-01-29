import os
# Set DEBUG to True to avoid Talisman HTTPS redirects
os.environ['DEBUG'] = 'True'

from app import app, db, User, EmailRecord
from werkzeug.security import generate_password_hash
import json

def verify_analytics():
    print("Verifying Analytics & Reporting API...")
    
    with app.test_client() as client:
        # Create a test user for auth logic
        with app.app_context():
            db.create_all()
            test_user = User.query.filter_by(email='test_analytics@example.com').first()
            if not test_user:
                test_user = User(
                    full_name="Tester", 
                    email='test_analytics@example.com', 
                    password=generate_password_hash('password123')
                )
                db.session.add(test_user)
                db.session.commit()
            test_user_id = test_user.id

        # Log in the user
        with client.session_transaction() as sess:
            sess['user_id'] = test_user_id
            sess['user_email'] = 'test_analytics@example.com'
            sess['user_name'] = 'Tester'

        # Test 1: Analytics Endpoint
        print("\n1. Testing /api/analytics...")
        resp = client.get('/api/analytics')
        if resp.status_code == 200:
            data = resp.get_json()
            if 'distribution' in data and 'trend' in data:
                print("✓ Success: Analytics data structure is correct.")
                print(f"  - Keys received: {list(data.keys())}")
            else:
                print("✗ Failure: Missing keys in analytics response.")
        else:
            print(f"✗ Failure: Analytics endpoint returned {resp.status_code}")

        # Test 2: Export CSV Endpoint
        print("\n2. Testing /api/export/csv...")
        resp = client.get('/api/export/csv')
        if resp.status_code == 200:
            content_type = resp.headers.get('Content-Type')
            disposition = resp.headers.get('Content-Disposition')
            
            if 'text/csv' in content_type and 'attachment' in disposition:
                print("✓ Success: CSV export headers are correct.")
                print(f"  - Content-Type: {content_type}")
                print(f"  - File size: {len(resp.data)} bytes")
            else:
                print(f"✗ Failure: Incorrect headers. Type: {content_type}, Disp: {disposition}")
        else:
            print(f"✗ Failure: Export endpoint returned {resp.status_code}")

if __name__ == "__main__":
    verify_analytics()
