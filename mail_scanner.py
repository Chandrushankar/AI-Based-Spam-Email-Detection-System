import imaplib
import email
from email.header import decode_header
import os

def decode_mime_words(s):
    """Decode MIMI encoded words into a string."""
    return "".join(
        word.decode(encoding or "utf-8") if isinstance(word, bytes) else word
        for word, encoding in decode_header(s)
    )

def scan_inbox(user_email, password, imap_server="imap.gmail.com"):
    """
    Connects to the IMAP server and fetches unread emails.
    Returns a list of dictionaries with subject and content.
    """
    messages = []
    try:
        # Connect to the server explicitly on Port 993
        mail = imaplib.IMAP4_SSL(imap_server, 993)
        mail.login(user_email, password)
        mail.select("inbox")

        # Search for unread emails (UNSEEN)
        status, response = mail.search(None, 'UNSEEN')
        
        if status != 'OK':
            return {"error": "Failed to search inbox. Please try again later."}

        # Get the list of email IDs
        email_ids = response[0].split()
        
        # Limit to last 5 to avoid timeouts/overload during evaluation
        for e_id in email_ids[-5:]:
            status, data = mail.fetch(e_id, '(RFC822)')
            if status != 'OK':
                continue
            
            raw_email = data[0][1]
            msg = email.message_from_bytes(raw_email)
            
            # Extract Subject
            subject = decode_mime_words(msg.get("Subject", "No Subject"))
            
            # Extract Sender
            sender = decode_mime_words(msg.get("From", "Unknown"))
            
            # Extract Content
            content = ""
            if msg.is_multipart():
                for part in msg.walk():
                    content_type = part.get_content_type()
                    content_disposition = str(part.get("Content-Disposition"))
                    
                    if content_type == "text/plain" and "attachment" not in content_disposition:
                        payload = part.get_payload(decode=True)
                        if payload:
                            try:
                                content = payload.decode(errors='ignore')
                            except:
                                content = str(payload)
                            break
            else:
                payload = msg.get_payload(decode=True)
                if payload:
                    try:
                        content = payload.decode(errors='ignore')
                    except:
                        content = str(payload)

            messages.append({
                "sender": sender,
                "subject": subject,
                "content": content
            })

        mail.logout()
        return messages

    except imaplib.IMAP4.error as e:
        err_msg = str(e)
        if "Application-specific password required" in err_msg or "AUTHENTICATIONFAILED" in err_msg.upper():
            return {"error": "Authentication failed. Gmail requires an 'App Password'. Ensure IMAP is enabled and your App Password is correct."}
        return {"error": f"IMAP Error: {err_msg}"}
    except (ConnectionRefusedError, TimeoutError, OSError) as e:
        return {"error": f"Network Error: Could not connect to {imap_server}. Please check your internet connection."}
    except Exception as e:
        return {"error": f"System Error: {str(e)}"}

if __name__ == "__main__":
    # Test script (requires Env vars or manual input)
    # TEST_EMAIL = os.environ.get('EMAIL')
    # TEST_PASS = os.environ.get('APP_PASSWORD')
    # print(scan_inbox(TEST_EMAIL, TEST_PASS))
    pass
