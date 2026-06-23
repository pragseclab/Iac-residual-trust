// Placeholder names to detect in URLs
export const placeholderNames: string[] = [
    'test',
    'example',
    'placeholder',
    'yourdomain',
    'foo',
    'bar',
    'mysite'
];

//URL white llst
 // Hardcoded trusted domains don't know why googleapis does not work
 export const trustedDomains: Set<string> = new Set([
    'googleapis.com',
    'narong.com'
]);


//IANA List
export const ianaList: Set<string> = new Set([
    'example.com', 
    'example.net', 
    'example.org', 
    'localhost', 
    'invalid', 
    'example', 
    'local', 
    'onion'
]);     


//set the tranco length for typo checking 
export const tranco_length: number = 1000;


//debugging state log 
// 'This host is alive'
// 'This host is unreponse'

export const log_state: {[key: string]: string} = {
    //1. Placeholder
    'placeholder': 'This URL looks like a placeholder.', 

    //2. Whitelist by user
    'whitelist': 'This URL is on white list by user.',

    //3. Typo
    'typoPopular': 'This URL might be a typo-squatting domain (close to popular domain:',
    'typoPreviousSeen': 'This URL might be a mistyped version of:', 
    
    //4. URL
    //4.1 with a specific port
    'urlPort': 'This URL is alive with port', 
    'urlNoPort': 'This URL seems to be dead port',
    
    //4.2 all ports
    'urlAllPorts': 'This URL is alive some ports still open.', 
    'urlAllNoPorts': 'This URL seems to be dead; no open ports.', 

    'urlNoDns': 'This URL does not resolve to a valid domain (no DNS record).', 

    //5. IP address
    //4.3 with a specific port
    'ipPort': 'This IP address is live with ',
    'ipNoPort': 'This IP address seems to be dead port', 

    //4.4 all port
    'ipAllPort': 'This IP is alive some ports still open.',
    'ipAllNoPort': 'This IP seems to be dead; no open ports.', 

    //6 IANA
    'iana' : 'Reserved by IANA'
};



//this is a list of the suffix false positives, e.g. security.org -> security.or (which generates false positive for later typo detection)
//eg ansible.builin 
//IANA reserved TLDs
export const unwantedSuffixes: string[] = [
    '.or', '.co', '.o', '.so', '.py', '.mc', '.sh', '.yaml', '.yml', '.event', '.rules', '.autocrlf', '.cf', '.txt', '.nl', '.toml',
    '.java', '.pub', '.zip', '.pl', '.sh', '.md', '.ini', '.erb', '.arpa', '.arpa.', '.0', '.conf', '.js', '.builtin', '.local', '.onion', 
    '.example', '.test', '.invalid', '.localhost', '.goo', '.vsxi'
];


//port mapping dictionary
export const schemeToPortMap: { [key: string]: number } = {
    'ftp:': 21,
    'ssh:': 22,
    'telnet:': 23,
    'smtp:': 25,
    'dns:': 53,
    'http:': 80,
    'pop3:': 110,
    'nntp:': 119,
    'imap4:': 143,
    'snmp:': 161,
    'ldap:': 389,
    'https:': 443,
    'smtps:': 465,
    'ldaps:': 636,
    'tftp:': 69,
    'http-alt:': 8080,
    'mysql:': 3306,
    'rdp:': 3389,
    'ws:': 80,
    'wss:': 443
};

//for typochecking 
export const validTlds = new Set([
    'com', 'org', 'net', 'edu', 'gov', 'io', 'co', 'info', 'ca', 'jp',
    'us', 'uk', 'de', 'fr', 'au', 'cn', 'es', 'it', 'nl', 'ru', 'br', 
    'in', 'mx', 'za', 'ch', 'se', 'no', 'fi', 'dk', 'ar', 'sg', 'kr', 
    'my', 'th', 'ph', 'vn', 'hk', 'nz', 'pt', 'gr', 'pl', 'tr', 'il',
    'ua', 'be', 'at', 'cz', 'hu', 'ro', 'sk', 'bg', 'si', 'hr', 'rs', 
    'lt', 'lv', 'ee', 'is', 'lu', 'mt', 'cy', 'sa', 'ae', 'qa', 'kw',
    'om', 'bh', 'eg', 'ng', 'ke', 'gh', 'tz', 'ug', 'zw', 'ma', 'tn',
    'al', 'mk', 'md', 'ge', 'am', 'az', 'kz', 'uz', 'kg', 'tm',
    'xyz', 'club', 'online', 'site', 'tech', 'store', 'blog', 'app', 
    'dev', 'digital', 'biz', 'pro', 'name', 'mobi', 'travel', 'tel',
    'int', 'aero', 'museum', 'coop', 'jobs', 'cat', 'asia', 'post', 
    'mil', 'gov', 'ac', 'ad', 'ae', 'af', 'ag', 'ai', 'al', 'ao', 
    'aq', 'ar', 'as', 'at', 'aw', 'ax', 'az', 'ba', 'bb', 'bd', 'bf',
    'bg', 'bh', 'bi', 'bj', 'bm', 'bn', 'bo', 'bq', 'bs', 'bt', 'bv',
    'bw', 'by', 'bz', 'cc', 'cd', 'cf', 'cg', 'ci', 'ck', 'cl', 'cm',
    'cr', 'cu', 'cv', 'cw', 'cx', 'dj', 'dm', 'do', 'dz', 'ec', 'ee',
    'er', 'et', 'eu', 'fj', 'fk', 'fm', 'fo', 'ga', 'gd', 'gf', 'gg',
    'gi', 'gl', 'gm', 'gp', 'gq', 'gs', 'gt', 'gu', 'gw', 'gy', 'hm',
    'hn', 'ht', 'im', 'io', 'je', 'jm', 'ki', 'km', 'kn', 'kp', 'la',
    'lc', 'lr', 'ls', 'ly', 'mc', 'me', 'mf', 'mg', 'mh', 'ml', 'mn',
    'mo', 'mp', 'ms', 'mu', 'mv', 'mw', 'mz', 'na', 'nc', 'ne', 'nf',
    'nr', 'nu', 'pf', 'pg', 'pk', 'pn', 'pw', 'py', 're', 'rw', 'sb',
    'sc', 'sd', 'sj', 'sl', 'sm', 'sn', 'sr', 'ss', 'st', 'sx', 'sz',
    'tc', 'tf', 'tg', 'tk', 'tl', 'to', 'tt', 'tv', 'um', 'va', 'vc',
    've', 'vg', 'vi', 'vu', 'wf', 'ws', 'ye', 'yt', 'zm'
]);


//API-key
export const apiKey = '7EAqqcunfx1XWLMSpgtdjR04n';  


//Endpoint API
export const url            = 'http://127.0.0.1:9090/check_ip';
export const url_port       = 'http://127.0.0.1:9090/check_ip_port';
export const url_validation = 'http://127.0.0.1:9090/validate_api_key';
