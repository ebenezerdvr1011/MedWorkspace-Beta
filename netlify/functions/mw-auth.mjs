import { getStore } from '@netlify/blobs';
import { STORE, configuredOrigin } from '../lib/accounts.mjs';
import { makeHandler } from '../lib/handler.mjs';
export default async req=>makeHandler(getStore({name:STORE,consistency:'strong'}),()=>process.env.MW_ADMIN_CONFIG,configuredOrigin(process.env.MW_APP_ORIGIN))(req);
export const config={path:['/mw-login','/mw-logout','/mw-admin','/mw-change-password','/mw-security'],rateLimit:{windowLimit:20,windowSize:60,aggregateBy:['ip','domain']}};
