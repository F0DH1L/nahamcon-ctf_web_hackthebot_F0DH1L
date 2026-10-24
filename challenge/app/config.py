import os
class Config:

    DB_PATH = os.getenv('DB_PATH', 'application.db')
    SECRET_KEY = os.getenv('SECRET_KEY', 'your_secret_key')
    SEARCH_ALLOWED_TAGS = {'style', 'strong', 'em', 'p', 'br', 'ul', 'li', 'ol'}
    REPORT_ALLOWED_TAGS = {'form', 'input', 'strong', 'em', 'p', 'style', 'br', 'ul', 'li', 'ol'}
    ALLOWED_TAGS = REPORT_ALLOWED_TAGS

    BLACKLISTED_ATTRIBUTES = [
        'onabort', 'onafterprint', 'onbeforeprint', 'onbeforeunload', 'onblur',
        'oncanplay', 'oncanplaythrough', 'onchange', 'onclick', 'oncontextmenu',
        'oncuechange', 'ondblclick', 'ondrag', 'ondragend', 'ondragenter',
        'ondragleave', 'ondragover', 'ondragstart', 'ondrop', 'ondurationchange',
        'onemptied', 'onended', 'onerror', 'onhashchange', 'oninput', 'oninvalid',
        'onkeydown', 'onkeypress', 'onkeyup', 'onload', 'onloadeddata',
        'onloadedmetadata', 'onloadstart', 'onmessage', 'onmousedown', 'onmousemove',
        'onmouseout', 'onmouseover', 'onmouseup', 'onmousewheel', 'onoffline',
        'ononline', 'onpagehide', 'onpageshow', 'onpaste', 'onpause', 'onplay',
        'onplaying', 'onpopstate', 'onprogress', 'onratechange', 'onreset',
        'onresize', 'onscroll', 'onsearch', 'onseeked', 'onseeking', 'onselect',
        'onshow', 'onstalled', 'onstorage', 'onsubmit', 'onsuspend', 'ontimeupdate',
        'ontoggle', 'onunload', 'onvolumechange', 'onwaiting', 'onwheel',
        'href', 'src', 'formaction', 'srcdoc', 'xmlns', 'crossorigin', 'poster',
        'code', 'data', 'usemap', 'archive', 'download',
        'onfocus', 'oncopy', 'oncut', 'onselectstart',
        'onbeforecopy', 'onbeforecut',
        'target','style'    
    ]

    BLACKLISTED_KEYWORDS = [
        'javascript:', 'data:', 'fetch', 'cookie', 'then', 'document', 'forms',
        'eval', 'alert', 'script', 'window', 'location', 'localStorage', 'sessionStorage',
        'XMLHttpRequest', 'ActiveX', 'setTimeout', 'setInterval', 'Function(', 'constructor',
        'require', 'onerror', 'onload'
    ]


    SESSION_COOKIE_NAME = 'session'
    SESSION_COOKIE_SECURE=False
    FLAG = os.getenv('FLAG', 'flag{css_injection_to_csrf_for_the_win}')
