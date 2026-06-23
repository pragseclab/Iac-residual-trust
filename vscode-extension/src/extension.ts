import * as vscode from 'vscode';
import * as tldjs from 'tldjs';
import * as tldts from 'tldts';
import * as path from 'path';
import * as dns from 'node:dns';
import levenshtein from 'fast-levenshtein';  
import axios from 'axios';  
import { placeholderNames, unwantedSuffixes, trustedDomains, ianaList, tranco_length, schemeToPortMap, log_state, validTlds, apiKey, url, url_port, url_validation} from './config'; //import configuration
import { Address4, Address6, AddressError } from 'ip-address';

//Global variables 
let previouslySeenDomains: Set<string> = new Set(); // Global Set to store all previously seen domains
let timeout: NodeJS.Timeout | undefined = undefined;  // For debouncing
let trancoTopDomains: Set<string> = new Set();  // Tranco domains
let checkedIpAddresses: Map<string, boolean> = new Map(); // Cache to store the checked IP addresses

let safeUrlDecorationType: vscode.TextEditorDecorationType;
let unsafeUrlDecorationType: vscode.TextEditorDecorationType;
let notSureUrlDecorationType: vscode.TextEditorDecorationType;

let isApiKeyValidated = false;  // Flag to track API key validation status
let apiKeyValid = true;  // Controls whether typing is allowed

let lastChangeTimestamp: number = Date.now();


// This method is called when the extension is activated
export async function activate(context: vscode.ExtensionContext) {
    console.log('Congratulations, your extension "DependoScope" is now active!');

    const disposable = vscode.commands.registerCommand('dependoScope.detection', () => {
        vscode.window.showInformationMessage('Welcome to DependoScope, remote references analysis');
    });

    context.subscriptions.push(disposable);

    // Initialize the decoration types
    safeUrlDecorationType = vscode.window.createTextEditorDecorationType({
        backgroundColor: 'rgba(0, 255, 0, 0.2)', // Light green background
        border: '1px solid rgba(0, 255, 0, 0.4)'  // Green border
    });

    unsafeUrlDecorationType = vscode.window.createTextEditorDecorationType({
        backgroundColor: 'rgba(255, 0, 0, 0.2)', // Light red background
        border: '1px solid rgba(255, 0, 0, 0.4)'  // Red border
    });

    notSureUrlDecorationType = vscode.window.createTextEditorDecorationType({
        backgroundColor: 'rgba(255, 165, 0, 0.2)', // Light orange background
        border: '1px solid rgba(255, 165, 0, 0.4)'  // Orange border
    });

    // Load Tranco top domains
    await loadTrancoTopDomains(context, tranco_length);

    // Register event listeners for updating URL decorations
    vscode.window.onDidChangeActiveTextEditor(editor => {
        if (editor) {
            updateDecorationsDebounced();
        }
    }, null, context.subscriptions);

    vscode.workspace.onDidChangeTextDocument(event => {
        if (vscode.window.activeTextEditor && event.document === vscode.window.activeTextEditor.document) {
            updateDecorationsDebounced();
        }
    }, null, context.subscriptions);
}

// Debounce function for updating URL decorations
function updateDecorationsDebounced() {
    if (timeout) {
        clearTimeout(timeout);
    }
    timeout = setTimeout(async () => {
        await updateDecorations();
    }, 300);  // Debounce by 300ms
}

//*****Funtions for remote references checking ********//
// Function to load Tranco top 1 million domains with vary length: user can set the length 
async function loadTrancoTopDomains(context: vscode.ExtensionContext, length:number): Promise<void> {
    const trancoPath = path.join(context.extensionPath, 'src/data', 'top-1m.txt');

    try {
        const fileUri = vscode.Uri.file(trancoPath);
        const data = await vscode.workspace.fs.readFile(fileUri);
        const content = Buffer.from(data).toString('utf-8');
        const domains = content.split(/\r?\n/).slice(0, length);

        // Store the full TLD+1 domains in the Set
        domains.forEach((domain) => {
            if (domain.trim()) {
                trancoTopDomains.add(domain.trim());
            }
        });
        console.log(`Tranco Top ${length} domains loaded into the set.`);
    } catch (error) {
        console.error('Error loading tranco-1m.txt:', error);
    }
}

// Function to get TLD+1 for a URL, removing "https://", "http://", and "www."
function getTldPlusOne(url: string): string | null {
    try {
        // Remove "http://", "https://", or "www." from the start of the URL
        let sanitizedUrl = url.replace(/^https?:\/\//, '').replace(/^www\./, '');
        let domain = tldjs.getDomain(sanitizedUrl); // Extract domain from sanitized URL

        if (domain) {
            return domain; // Return TLD+1, e.g., 
        }
    } catch (error) {
        console.warn(`Error parsing URL: ${url} - ${error}`);
    }
    return null;
}

// Function to resolve domain name to an IP address for NMAP
async function resolveDomainToIp(domain: string): Promise<string | null> {
    return new Promise((resolve, reject) => {
        dns.lookup(domain, (err, address) => {
            if (err) {
                console.error(`Error resolving domain ${domain}:`, err);
                resolve(null);  // Return null if resolution fails
            } else {
                console.log(`Resolved ${domain} to IP address ${address}`);
                resolve(address);  // Return the resolved IP address
            }
        });
    });
}

// Function to check if a domain is a placeholder 
function isPlaceholder(url: string): boolean {
    const placeholderPattern = new RegExp(`(${placeholderNames.join('|')})`, 'i');  // Case-insensitive
    return placeholderPattern.test(url);
}

// Function to detect potential typosquatting, returning which type of typo (popular or previously seen)
function isPotentialTypo(url: string, threshold: number = 2): { isPopularTypo: boolean, isSeenTypo: boolean, similarDomain: string | null } {
    const tldPlusOne = getTldPlusOne(url);

    if (trancoTopDomains.has(tldPlusOne || '')){
        return { isPopularTypo: false, isSeenTypo: false, similarDomain: null }; 
    }

    if (!tldPlusOne) {
        return { isPopularTypo: false, isSeenTypo: false, similarDomain: null };
    }

    // Check previously seen domains first
    for (const domain of previouslySeenDomains) {
        const distance = levenshtein.get(domain, tldPlusOne);

        if (distance > 0 && distance <= threshold) {
            return { isPopularTypo: false, isSeenTypo: true, similarDomain: domain };
        }
    }

    // Check Tranco top domains for typosquatting
    for (const domain of trancoTopDomains) {
        const distance = levenshtein.get(domain, tldPlusOne);

        if (distance > 0 && distance <= threshold) {
            return { isPopularTypo: true, isSeenTypo: false, similarDomain: domain };
        }
    }

    return { isPopularTypo: false, isSeenTypo: false, similarDomain: null };
}


// Function to check if tldPlusOne ends with any of the unwanted suffixes
function hasUnwantedSuffix(domain: string, suffixes: string[]): boolean {
    return suffixes.some(suffix => domain.endsWith(suffix));
}

// Function to check if an IP address is alive using Flask server with all ports
async function isIpAlive(ip: string): Promise<boolean> {
    // Check the cache first
    // if (checkedIpAddresses.has(ip)) {
    //     return checkedIpAddresses.get(ip)!; // Return cached result if exists
    // }
    try {
        const response = await axios.post(
            url, 
            { ip },  // Only send the IP in the request body
            {
                headers: {
                    'apiKey': apiKey  // Send the API key in the headers
                }
            }
        );        
        
        const isAlive = response.data.is_alive;
        // Cache the result
        checkedIpAddresses.set(ip, isAlive);
        return isAlive;
    } catch (error) {
        console.error(`Error checking IP via Flask server: ${error}`);
        checkedIpAddresses.set(ip, false); // Cache the result as false in case of error
        return false;
    }
}


// Function to check if an IP address is alive using Flask server with a specific port
async function isIpAliveWithPort(ip: string, port: string): Promise<boolean> {
    const cacheKey = `${ip}:${port}`; // Use IP and port as the cache key
    // if (checkedIpAddresses.has(cacheKey)) {
    //     return checkedIpAddresses.get(cacheKey)!; // Return cached result if it exists
    // }

    try {
        const response = await axios.post(
            url_port, 
            { ip, port },
            {
                headers: {
                    'apiKey': apiKey  // Send the API key in the headers
                }
            }
        );      
        
        const isAlive = response.data.is_alive;
        
        // Cache the result using the IP and port combination as the key
        checkedIpAddresses.set(cacheKey, isAlive);
        return isAlive;
    } catch (error) {
        console.error(`Error checking IP and port via Flask server: ${error}`);
        
        // Cache the result as false in case of error
        checkedIpAddresses.set(cacheKey, false);
        return false;
    }
}

// Helper function to validate the API key
async function validateApiKey(apiKey: string) {
    try {
        const response = await axios.post(
            url_validation,  // URL
            {},  
            {
                headers: { 'apiKey': apiKey }  
            }
        );
        return response.status === 200;  
    } catch (error) {
        console.error(`API Key validation failed: ${error}`);
        return false;  
    }
}

// Main function for API checking
async function checkApiKeyAndProceed(apiKey: string) {
    if (isApiKeyValidated) {
        return;
    }

    const isValid = await validateApiKey(apiKey);
    if (!isValid) {
        console.log('Invalid API key, please update your API key or check the server.');
        vscode.window.showErrorMessage('Invalid API key. Please update your API key.');
        apiKeyValid = false;
        return;
    }

    isApiKeyValidated = true;
    apiKeyValid = true;
    console.log('API key is valid, proceeding with detections...');
}

// Function to non proceed detection of user input if API key is invalid
function blockProcess(event: vscode.TextDocumentChangeEvent) {
    if (!apiKeyValid) {
        const editor = vscode.window.activeTextEditor;
        if (!editor) {
            return;
        }
    }
}


// Port extraction and protocol mapping
function getPortFromScheme(urlString: string) {
    
    const url = new URL(urlString);

    if (url.port) {
        return url.port;
    }

    const defaultPort = schemeToPortMap[url.protocol]; 

    return defaultPort || 'Unknown scheme';
}

// Check if urlOrIp starts with any of the schemes in the map
function checkScheme(urlOrIp: string): boolean {
    for (const scheme of Object.keys(schemeToPortMap)) {
        if (urlOrIp.startsWith(scheme)) {
            return true;  
        }
    }
    return false;
}

//Check ip_address format without scheme
function ip_detection(host: string): boolean {
    try {
        host = host.replace(/^[a-zA-Z][a-zA-Z\d+\-.]*:\/\//, '');

        const [ip, port] = host.split(':');
        let isValid = false;

        if (Address4.isValid(ip)) {
            const ipv4 = new Address4(ip);
            console.log(`Valid IPv4 address detected: ${ip}`);
            isValid = true;
        } else if (Address6.isValid(ip)) {
            const ipv6 = new Address6(ip);
            console.log(`Valid IPv6 address detected: ${ip}`);
            isValid = true;
        } else {
            console.error(`Invalid IP address: ${ip}`);
            return false;
        }

        if (port) {
            console.log(`Port detected: ${port}`);
        }

        return isValid;  // Return true if it's a valid IPv4 or IPv6 address
    } catch (err) {
        if (err instanceof AddressError) {
            console.error(`IP Address parsing error: ${err.message}`);
        }
        return false;  // Return false if the address is not valid
    }
}
///***** End of funtions for remote references checking ********///


//****** Main function for all detections **********///
async function updateDecorations() {
    const editor = vscode.window.activeTextEditor;
    if (!editor) {
        return;
    }

    // Check if the editor is empty
    const text = editor.document.getText();
    if (text.trim() === '') {
        previouslySeenDomains.clear();  // Clear the previouslySeenDomains set
        console.log('Editor is empty, clearing previouslySeenDomains');
        return; 
    }

    // Check the api_key
    await checkApiKeyAndProceed(apiKey);
    if (!apiKeyValid) {
        console.log('Stopping further processing due to invalid API key.');
        return;
    }

    // const urlPattern = /(?<![:\w])(?:[a-zA-Z][a-zA-Z\d+\-.]*:\/\/)?(?:[^\s/$.?#]+\.)+[a-zA-Z]{2,}(?:[^\s]*)|\b\d{1,3}(\.\d{1,3}){3}\b(?:[^\s]*)/g; //include both URLs and IP addresses
    const urlPattern = /(?<![:\w])(?:[a-zA-Z][a-zA-Z\d+\-.]*:\/\/)?(?:\b\d{1,3}(\.\d{1,3}){3}\b|[^\s/$.?#]+\.[a-zA-Z]{2,})(:\d{1,5})?(?:[^\s]*)/g;  //include both URLs and IP addresses
    const safeUrlMatches: vscode.DecorationOptions[] = [];
    const unsafeUrlMatches: vscode.DecorationOptions[] = [];
    const notSureUrlMatches: vscode.DecorationOptions[] = [];

    // main loop to detect remote references from VSCode window editor.
    let match;
    while ((match = urlPattern.exec(text)) !== null) {
        const startPos = editor.document.positionAt(match.index);
        const endPos = editor.document.positionAt(match.index + match[0].length);
        const decoration: vscode.DecorationOptions = { 
            range: new vscode.Range(startPos, endPos),
            hoverMessage: ''  // Placeholder for hover messages
        };

        const urlOrIp = match[0].replace(/'/g, '');  // Remove all single quotes from the matched URL or IP
        const tldPlusOne = getTldPlusOne(urlOrIp); //-> const tldPlusOne = tldjs.getDomain(urlOrIp); //doens't work because it will get everytime
        const sudDomain = tldjs.getSubdomain(urlOrIp);
        const tldSuffix = tldjs.getPublicSuffix(urlOrIp);  // Get the valid TLD suffix (e.g., 'com')
        const hostname = tldts.getHostname(urlOrIp);
        console.log(`match urlOrIP: ${match[0]}`); // This will log each matched URL or IP
        console.log(`tldPlusOne: ${tldPlusOne}`);
        console.log(`sudDomain: ${sudDomain}`);
        console.log(`suffix: ${tldSuffix}`);
        console.log(`hostname: ${hostname}`);
        console.log(`previouse seen: ${[...previouslySeenDomains]}`);

        // on the fly add previousSeenDomain with valid suffix and not in Tranco list
        function addPreviouslySeenDomain() {
            const currentTimestamp = Date.now();
            const editor = vscode.window.activeTextEditor;
        
            if (!editor) {
                return;
            }
        
            // Capture the domain we are trying to add
            const domainToAdd = getTldPlusOne(urlOrIp);
        
            if (!domainToAdd) {
                return;
            }
        
            // Start the 5-second delay
            setTimeout(() => {
                // If no new changes occurred during the delay, proceed
                if (Date.now() - lastChangeTimestamp >= 5000) {
                    // Get the current text in the document to check if the domain still exists
                    const currentText = editor.document.getText();
        
                    // Ensure the domain still exists in the current text before adding it
                    if (currentText.includes(domainToAdd)) {
                        if (
                            tldSuffix &&
                            !hasUnwantedSuffix(domainToAdd, unwantedSuffixes) &&
                            validTlds.has(tldSuffix.toLowerCase()) &&
                            !trancoTopDomains.has(domainToAdd)
                        ) {
                            previouslySeenDomains.add(domainToAdd);
                            console.log(`Added ${domainToAdd} to previouslySeenDomains after a 5-second delay.`);
                        }
                    } else {
                        console.log(`Domain ${domainToAdd} no longer exists in the document. Skipping addition.`);
                    }
                } else {
                    console.log(`Changes detected within the delay period. Skipping adding ${domainToAdd}.`);
                }
            }, 5000);
        }

        //0. early exist for false positive 
        //eg. ansible.builtin.get_url, /etc/foo.conf
        if ((!tldPlusOne || !tldSuffix || hasUnwantedSuffix(tldPlusOne, unwantedSuffixes)) && !ip_detection(urlOrIp)) {
            continue;
        }


        //1. check if the URL is a placeholder and URL is not in the IANA list 
        if (isPlaceholder(urlOrIp) && !ianaList.has(tldPlusOne || '') && !ip_detection(urlOrIp)) {
            decoration.hoverMessage = log_state['placeholder'];
            notSureUrlMatches.push(decoration);
            continue;
        } 

        //2. IANA 
        if (ianaList.has(tldPlusOne || '') && !ip_detection(urlOrIp)) {
            decoration.hoverMessage = log_state['iana'];
            safeUrlMatches.push(decoration);
            continue;
        } 

        //3. white list URL by user 
        //Bug: googleapis.com -> it cannot extract the tldPlusOne.
        if (trustedDomains.has(tldPlusOne || '') && !ip_detection(urlOrIp)){
            decoration.hoverMessage = log_state['whitelist'];
            safeUrlMatches.push(decoration);
            if (tldPlusOne && !hasUnwantedSuffix(tldPlusOne, unwantedSuffixes)) {
                previouslySeenDomains.add(tldPlusOne);
            }
            continue;
        }

        //4. Check if the URL is a potential typo using Levenshtein Distance both with Tranco and URLs that add to seen list.
        const typoResult = isPotentialTypo(urlOrIp);
        if (typoResult.isPopularTypo) {
            decoration.hoverMessage = `${log_state['typoPopular']}${typoResult.similarDomain})`;
            notSureUrlMatches.push(decoration);
            continue;
        } else if (typoResult.isSeenTypo) {
            decoration.hoverMessage = `${log_state['typoPreviousSeen']}${typoResult.similarDomain}`;
            notSureUrlMatches.push(decoration);
            continue;
        }


        //5. URL: not a Placeholder, white list, or Trancolist. Check DNS record, then do nmap : a) with protocol, b) without protocol BUG: googleapis.com cannot extract the tld+1
        // Check if the domain is in Tranco list, then do nmap
        //a) with protocol http://example.com or https://example.com:9000 -> check only corresponding provided port         
        if (checkScheme(urlOrIp) && !ip_detection(urlOrIp)) {
            const port = String(getPortFromScheme(urlOrIp));
            console.log(port);
            const resolvedIp = await resolveDomainToIp(tldPlusOne || '');  //dns with tld+1

            if (resolvedIp) {
                const isAlive = await isIpAliveWithPort(resolvedIp, port);  // Check if the resolved IP is alive
                if (isAlive) {
                    decoration.hoverMessage = `${log_state['urlPort']} ${port} opens`;
                    safeUrlMatches.push(decoration);
                    addPreviouslySeenDomain();
                } else {
                    decoration.hoverMessage = `${log_state['urlNoPort']} ${port} is not opened.`;
                    unsafeUrlMatches.push(decoration);
                    addPreviouslySeenDomain();
                }
            } else {
                decoration.hoverMessage = `${log_state['urlNoDns']}`;
                unsafeUrlMatches.push(decoration);
                addPreviouslySeenDomain();
            }
            continue;
        } 
        
        //b1) without protocol example.com -> check all top 20 or 50 ports 
        if (!checkScheme(urlOrIp) && !urlOrIp.includes(':') && !ip_detection(urlOrIp) ) {
            //normal without port 
            const resolvedIp = await resolveDomainToIp(tldPlusOne || '');
            if (resolvedIp) {
                const isAlive = await isIpAlive(resolvedIp);  // Check if the resolved IP is alive
                if (isAlive) {
                    decoration.hoverMessage = `${log_state['urlAllPorts']}`;
                    safeUrlMatches.push(decoration);
                    addPreviouslySeenDomain();
                } else {
                    decoration.hoverMessage = `${log_state['urlAllNoPorts']}`;
                    unsafeUrlMatches.push(decoration);
                    addPreviouslySeenDomain();
                }
            } else {
                decoration.hoverMessage = `${log_state['urlNoDns']}`;
                unsafeUrlMatches.push(decoration);
                addPreviouslySeenDomain();
            }
            continue;
        }


        // b2) without protocal but includes port securitee.org:22 the URLs object cannot handle the domain without schemes, so use regex
        if (!checkScheme(urlOrIp) && urlOrIp.includes(':') && !ip_detection(urlOrIp)) {
            const portRegex = /:(\d+)$/;  // Matches the port at the end of the string //Improve use split (:)
            const match = urlOrIp.match(portRegex);
        
            if (match) {
                let port = (match[1]); 
                const resolvedIp = await resolveDomainToIp(tldPlusOne || '');

                if (resolvedIp) {
                    //TODO if port then do specific port 
                    const isAlive = await isIpAliveWithPort(resolvedIp, port);  // Check if the resolved IP is alive
                    if (isAlive) {
                        decoration.hoverMessage = `${log_state['urlPort']} ${port} opens`;
                        safeUrlMatches.push(decoration);
                        addPreviouslySeenDomain();
                    } else {
                        decoration.hoverMessage = `${log_state['urlNoPort']} ${port} is not opened.`;
                        unsafeUrlMatches.push(decoration);
                        addPreviouslySeenDomain();
                    }
                } else {
                    decoration.hoverMessage = `${log_state['urlNoDns']}`;
                    unsafeUrlMatches.push(decoration);
                    addPreviouslySeenDomain();
                }
            }
            continue;
        }

        //6: IP address 
        //a) without scheme with port :
        if (ip_detection(urlOrIp) && !checkScheme(urlOrIp) && urlOrIp.includes(':')){
            console.log('IP address without scheme, with port'); 
            const [ip, port] = urlOrIp.split(':');
            console.log(ip, port);
            const isAlive = await isIpAliveWithPort(ip, port);
            if (isAlive) {
                decoration.hoverMessage = `${log_state['ipPort']} ${port} opens`;
                safeUrlMatches.push(decoration);
            } else {
                decoration.hoverMessage = `${log_state['ipNoPort']}, ${port} is not opened.`;
                unsafeUrlMatches.push(decoration);
            }
            continue;            
        }

        //b) without scheme without port :  
        if (ip_detection(urlOrIp) && !checkScheme(urlOrIp) && !urlOrIp.includes(':')){
            console.log('IP address without scheme and without port'); 
            const isAlive = await isIpAlive(urlOrIp);
            if (isAlive) {
                decoration.hoverMessage = `${log_state['ipAllPort']}`;
                safeUrlMatches.push(decoration);
            } else {
                decoration.hoverMessage = `${log_state['ipAllNoPort']}`;
                unsafeUrlMatches.push(decoration);
            }
            continue;            
        }

        //c) with scheme e.g https://8.8.8.8
        if (ip_detection(urlOrIp) && checkScheme(urlOrIp)){
            console.log('IP address with scheme'); 
            console.log(urlOrIp.split(':').length);

            let ip = urlOrIp.replace(/^[a-zA-Z][a-zA-Z\d+\-.]*:\/\/|[^\d.]+/, ''); //remove the protocol
            console.log(ip);

            const port = String(getPortFromScheme(urlOrIp));
            console.log(port);

            if (ip.split(':').length >= 2){ //included port e.g https://8.8.8.8:21
                let ip_split = ip.split(':');
                const isAlive = await isIpAliveWithPort(ip_split[0], port);
                if (isAlive) {
                    decoration.hoverMessage = `${log_state['ipPort']} ${port} opens`;
                    safeUrlMatches.push(decoration);
                } else {
                    decoration.hoverMessage = `${log_state['ipNoPort']} ${port} is not opened.`;
                    unsafeUrlMatches.push(decoration);
                }
            }else{  //wihtout port e.g http://8.8.8.8 
                const isAlive = await isIpAliveWithPort(ip, port);
                if (isAlive) {
                    decoration.hoverMessage = `${log_state['ipPort']} ${port} opens`;
                    safeUrlMatches.push(decoration);
                } else {
                    decoration.hoverMessage = `${log_state['ipNoPort']} ${port} is not opened.`;
                    unsafeUrlMatches.push(decoration);
                }
            }
            continue;
        }
    }

    // Clear previous decorations
    editor.setDecorations(safeUrlDecorationType, []);
    editor.setDecorations(unsafeUrlDecorationType, []);
    editor.setDecorations(notSureUrlDecorationType, []);

    // Apply new decorations
    editor.setDecorations(safeUrlDecorationType, safeUrlMatches);
    editor.setDecorations(unsafeUrlDecorationType, unsafeUrlMatches);
    editor.setDecorations(notSureUrlDecorationType, notSureUrlMatches);
}

// Register the listener for document changes
vscode.workspace.onDidChangeTextDocument(event => {
    if (vscode.window.activeTextEditor && event.document === vscode.window.activeTextEditor.document) {
        blockProcess(event); 
        updateDecorationsDebounced();
    }
});

vscode.workspace.onDidChangeTextDocument(event => {
    if (vscode.window.activeTextEditor && event.document === vscode.window.activeTextEditor.document) {
        const changes = event.contentChanges;
        if (changes.some(change => /\s/.test(change.text))) {  // Check if the change involves whitespace (spaces, new lines, etc.)
            lastChangeTimestamp = Date.now();
        }
    }
});

// This method is called when your extension is deactivated
export function deactivate() {}
