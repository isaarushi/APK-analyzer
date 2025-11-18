class PermissionsChecker:
    def __init__(self):
        self.dangerous_permissions = {
            'android.permission.CAMERA': 'Can access device camera',
            'android.permission.RECORD_AUDIO': 'Can record audio',
            'android.permission.ACCESS_FINE_LOCATION': 'Can access precise location',
            'android.permission.ACCESS_COARSE_LOCATION': 'Can access approximate location',
            'android.permission.READ_CONTACTS': 'Can read contacts',
            'android.permission.WRITE_CONTACTS': 'Can modify contacts',
            'android.permission.READ_SMS': 'Can read SMS messages',
            'android.permission.SEND_SMS': 'Can send SMS messages',
            'android.permission.CALL_PHONE': 'Can make phone calls',
            'android.permission.READ_CALL_LOG': 'Can read call history',
            'android.permission.WRITE_EXTERNAL_STORAGE': 'Can write to external storage',
            'android.permission.READ_EXTERNAL_STORAGE': 'Can read external storage',
            'android.permission.INTERNET': 'Can access internet'
        }
        
        self.risky_combinations = [
            (['android.permission.CAMERA', 'android.permission.INTERNET'], 
             'Can capture and transmit photos'),
            (['android.permission.RECORD_AUDIO', 'android.permission.INTERNET'], 
             'Can record and transmit audio'),
            (['android.permission.ACCESS_FINE_LOCATION', 'android.permission.INTERNET'], 
             'Can track and transmit location'),
            (['android.permission.READ_CONTACTS', 'android.permission.INTERNET'], 
             'Can access and transmit contacts'),
            (['android.permission.READ_SMS', 'android.permission.INTERNET'], 
             'Can read and transmit SMS messages')
        ]
    
    def analyze_permissions(self, permissions):
        """Analyze permissions for potential risks"""
        analysis = {
            'dangerous_count': 0,
            'risky_combinations': [],
            'permission_details': []
        }
        
        # Check individual permissions
        for perm in permissions:
            if perm in self.dangerous_permissions:
                analysis['dangerous_count'] += 1
                analysis['permission_details'].append({
                    'permission': perm,
                    'description': self.dangerous_permissions[perm],
                    'risk_level': 'High' if perm in ['android.permission.CAMERA', 
                                                   'android.permission.RECORD_AUDIO',
                                                   'android.permission.ACCESS_FINE_LOCATION'] else 'Medium'
                })
        
        # Check risky combinations
        for combo, description in self.risky_combinations:
            if all(perm in permissions for perm in combo):
                analysis['risky_combinations'].append({
                    'permissions': combo,
                    'risk_description': description
                })
        
        return analysis
