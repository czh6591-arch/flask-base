from datetime import datetime
from flask import request

from .. import db


class AuditLog(db.Model):
    __tablename__ = 'audit_logs'
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'))
    action_type = db.Column(db.String(64))
    request_path = db.Column(db.String(256))
    ip_address = db.Column(db.String(64))
    user_agent = db.Column(db.String(256))
    timestamp = db.Column(db.DateTime, default=datetime.utcnow)
    extra_data = db.Column(db.JSON)

    @staticmethod
    def log_action(user_id, action_type, extra_data=None):
        """Log an action to the audit log"""
        log_entry = AuditLog(
            user_id=user_id,
            action_type=action_type,
            request_path=request.path,
            ip_address=request.remote_addr,
            user_agent=request.user_agent.string,
            extra_data=extra_data or {}
        )
        db.session.add(log_entry)
        db.session.commit()
        
        # Also log to JSON file
        import json
        import os
        log_dir = 'logs'
        if not os.path.exists(log_dir):
            os.makedirs(log_dir)
        log_file = os.path.join(log_dir, 'audit_log.json')
        
        log_data = {
            'id': log_entry.id,
            'user_id': log_entry.user_id,
            'action_type': log_entry.action_type,
            'request_path': log_entry.request_path,
            'ip_address': log_entry.ip_address,
            'user_agent': log_entry.user_agent,
            'timestamp': log_entry.timestamp.isoformat(),
            'extra_data': log_entry.extra_data
        }
        
        with open(log_file, 'a') as f:
            json.dump(log_data, f)
            f.write('\n')

    def __repr__(self):
        return '<AuditLog \'%s-%s\'>' % (self.user_id, self.action_type)