import {getStore} from '@netlify/blobs';
import {STORE,configuredOrigin} from '../lib/accounts.mjs';
import {gateWithStore} from '../lib/gate.mjs';
export default async function gate(req,context){return gateWithStore(req,context,getStore({name:STORE,consistency:'strong'}),Netlify.env.get('MW_ADMIN_CONFIG'),configuredOrigin(Netlify.env.get('MW_APP_ORIGIN')),Netlify.env.get('MW_GOOGLE_CLIENT_ID')||'')}
