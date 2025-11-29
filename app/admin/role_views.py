from flask import (
    Blueprint,
    abort,
    flash,
    redirect,
    render_template,
    request,
    url_for,
    jsonify
)
from flask_login import current_user, login_required

from app import db
from app.decorators import admin_required
from app.models import Role, AuditLog


role = Blueprint('role', __name__)


# API for roles
@role.route('/api/roles', methods=['GET'])
@login_required
@admin_required
def get_roles():
    """Get all roles"""
    roles = Role.query.all()
    role_list = []
    for role in roles:
        role_list.append({
            'id': role.id,
            'name': role.name,
            'index': role.index,
            'default': role.default,
            'permissions': role.permissions,
            'parent_id': role.parent_id
        })
    return jsonify({'roles': role_list})


@role.route('/api/roles', methods=['POST'])
@login_required
@admin_required
def create_role():
    """Create a new role"""
    data = request.get_json()
    if not data or 'name' not in data:
        return jsonify({'error': 'Name is required'}), 400
    
    if Role.query.filter_by(name=data['name']).first():
        return jsonify({'error': 'Role already exists'}), 400
    
    role = Role(
        name=data['name'],
        index=data.get('index'),
        default=data.get('default', False),
        permissions=data.get('permissions', 0),
        parent_id=data.get('parent_id')
    )
    db.session.add(role)
    db.session.commit()
    
    # Log action
    AuditLog.log_action(current_user.id, 'create_role', {'role_id': role.id, 'role_name': role.name})
    
    return jsonify({
        'id': role.id,
        'name': role.name,
        'index': role.index,
        'default': role.default,
        'permissions': role.permissions,
        'parent_id': role.parent_id
    }), 201


@role.route('/api/roles/<int:role_id>', methods=['PUT'])
@login_required
@admin_required
def update_role(role_id):
    """Update an existing role"""
    role = Role.query.get(role_id)
    if not role:
        return jsonify({'error': 'Role not found'}), 404
    
    data = request.get_json()
    if not data:
        return jsonify({'error': 'No data provided'}), 400
    
    if 'name' in data:
        role.name = data['name']
    if 'index' in data:
        role.index = data['index']
    if 'default' in data:
        role.default = data['default']
    if 'permissions' in data:
        role.permissions = data['permissions']
    if 'parent_id' in data:
        role.parent_id = data['parent_id']
    
    db.session.add(role)
    db.session.commit()
    
    # Log action
    AuditLog.log_action(current_user.id, 'update_role', {'role_id': role.id, 'role_name': role.name})
    
    return jsonify({
        'id': role.id,
        'name': role.name,
        'index': role.index,
        'default': role.default,
        'permissions': role.permissions,
        'parent_id': role.parent_id
    })


# Web interface for roles
@role.route('/roles')
@login_required
@admin_required
def roles():
    """Role management page"""
    roles = Role.query.all()
    return render_template('admin/roles.html', roles=roles)


@role.route('/roles/new')
@login_required
@admin_required
def new_role():
    """New role page"""
    all_roles = Role.query.all()
    return render_template('admin/new_role.html', roles=all_roles)


@role.route('/roles/<int:role_id>')
@login_required
@admin_required
def edit_role(role_id):
    """Edit role page"""
    role = Role.query.get(role_id)
    if not role:
        abort(404)
    all_roles = Role.query.all()
    return render_template('admin/edit_role.html', role=role, roles=all_roles)


# Audit log views
@role.route('/logs')
@login_required
@admin_required
def audit_logs():
    """Audit log page"""
    page = request.args.get('page', 1, type=int)
    per_page = 20
    
    filters = {}
    if 'type' in request.args:
        filters['action_type'] = request.args['type']
    if 'user' in request.args:
        filters['user_id'] = request.args['user']
    
    pagination = AuditLog.query.filter_by(**filters).order_by(AuditLog.timestamp.desc()).paginate(page=page, per_page=per_page, error_out=False)
    
    return render_template('admin/audit_logs.html', logs=pagination.items, pagination=pagination)


# API for audit logs
@role.route('/api/logs')
@login_required
@admin_required
def get_audit_logs():
    """Get audit logs with filters"""
    page = request.args.get('page', 1, type=int)
    per_page = request.args.get('per_page', 20, type=int)
    
    filters = {}
    if 'type' in request.args:
        filters['action_type'] = request.args['type']
    if 'user' in request.args:
        filters['user_id'] = request.args['user']
    if 'start_time' in request.args:
        filters['timestamp__gte'] = request.args['start_time']
    if 'end_time' in request.args:
        filters['timestamp__lte'] = request.args['end_time']
    
    logs = AuditLog.query.filter_by(**filters).order_by(AuditLog.timestamp.desc()).paginate(page=page, per_page=per_page, error_out=False)
    
    log_list = []
    for log in logs.items:
        log_list.append({
            'id': log.id,
            'user_id': log.user_id,
            'action_type': log.action_type,
            'request_path': log.request_path,
            'ip_address': log.ip_address,
            'user_agent': log.user_agent,
            'timestamp': log.timestamp.isoformat(),
            'extra_data': log.extra_data
        })
    
    return jsonify({
        'logs': log_list,
        'total': logs.total,
        'page': logs.page,
        'pages': logs.pages
    })