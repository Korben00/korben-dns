export const normalizeSuffix=value=>value.trim().replace(/^\.+|\.+$/g,'').toLowerCase();
export const normalizeHost=value=>value.trim().replace(/\.+$/g,'').toLowerCase();
const label=s=>!!s&&s.length<=63&&/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(s);
export const validSuffix=s=>label(s)&&!['local','localhost','onion','arpa','invalid','test','example','com','net','org','fr'].includes(s);
export const validHost=s=>s==='@'||s.length<=180&&s.split('.').every(label);
export function canonicalIP(input){const value=input.trim();if(/^\d+\.\d+\.\d+\.\d+$/.test(value)){const parts=value.split('.');if(parts.every(p=>/^(0|[1-9][0-9]{0,2})$/.test(p)&&Number(p)<=255)){const ip=parts.map(Number).join('.');if(ip==='0.0.0.0'||ip==='255.255.255.255'||Number(parts[0])>=224&&Number(parts[0])<=239)return null;return ip;}return null;}if(!value.includes(':')||/[^0-9a-fA-F:.]/.test(value))return null;try{const ip=new URL('http://['+value+']/').hostname.slice(1,-1).toLowerCase();if(ip==='::'||ip.startsWith('ff'))return null;return ip;}catch{return null;}}
export const duplicateRecord=(zone,host,ip)=>!!ip&&zone.records.some(r=>normalizeHost(r.host)===normalizeHost(host)&&canonicalIP(r.ip)===ip);
