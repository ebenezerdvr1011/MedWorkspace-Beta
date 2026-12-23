from playwright.sync_api import sync_playwright
from pathlib import Path
import base64,zipfile,io
root=Path(__file__).resolve().parents[1]
with sync_playwright() as p:
 b=p.chromium.launch(executable_path='/usr/bin/chromium',headless=True,args=['--no-sandbox']); c=b.new_context(service_workers='block');page=c.new_page();errors=[];page.on('pageerror',lambda err:errors.append(str(err)))
 def route(r):
  path=r.request.url.split('http://localhost:8765/',1)[-1].split('?')[0]
  if path=='mw-session':return r.fulfill(status=204,headers={'X-MW-Account':'owner','X-MW-Role':'admin'})
  if path=='mw-security':return r.fulfill(json={'enabled':False})
  if path=='mw-admin':return r.fulfill(json={'accounts':[],'audit':[]})
  file=root/(path or 'index.html')
  if file.is_file():return r.fulfill(path=file,content_type='text/html' if file.suffix=='.html' else 'application/javascript' if file.suffix=='.js' else 'text/css' if file.suffix=='.css' else 'application/octet-stream')
  return r.fulfill(status=404)
 html=(root/'index.html').read_text();mock="""<script>Object.defineProperty(window,'localStorage',{value:{getItem:()=>null,setItem:()=>{}}});window.fetch=async(path)=>{if(path==='/mw-session')return new Response(null,{status:204,headers:{'X-MW-Account':'owner','X-MW-Role':'admin'}});if(path==='/mw-security')return new Response(JSON.stringify({enabled:false}));if(path==='/mw-admin')return new Response(JSON.stringify({accounts:[],audit:[]}));throw Error('unexpected request')};</script>""";html=html.replace('<head>','<head>'+mock,1).replace('<link rel="stylesheet" href="./beta.css">','<style>'+(root/'beta.css').read_text()+'</style>');
 for n in ['beta-core.js','beta-storage.js','rc-core.js','beta-workspace.js']:html=html.replace('<script src="./'+n+'"></script>','<script>'+(root/n).read_text()+'</script>')
 html=html.replace('<script src="./pwa.js" defer></script>','');page.set_content(html);page.wait_for_function("!document.querySelector('.layout').inert && !!document.querySelector('#betaLong')",timeout=10000)
 print('secure',page.evaluate('isSecureContext'), 'errors',errors)
 assert '1.0' in page.title();assert page.evaluate('icdRows.filter(r=>/^E11(?:\\.\\d)?$/.test(r[0])).length')==11
 for id in ['betaLong','betaCalc','betaDrug','betaBrain','betaDocs','betaCloud','betaSecurity']:
  page.click('#'+id);page.locator('#betaDialog').wait_for();assert len(page.locator('#betaContent').inner_text())>30
  if id=='betaDocs':
   page.select_option('#betaDocType','ref');page.fill('#rcRefTo','RS Dummy');assert 'RS Dummy' in page.locator('#betaDocText').inner_text()
   with page.expect_download() as d:page.click('#betaDocx')
   f=d.value.path();assert zipfile.ZipFile(f).testzip() is None;assert 'word/document.xml' in zipfile.ZipFile(f).namelist()
  page.click('#betaClose')
 page.locator('#nav [data-section=exam]').click();page.fill('[data-path="e.exam.weight"]','65');page.fill('[data-path="e.exam.height"]','160');page.select_option('[data-path="e.specialty.pregnancyStatus"]','Tidak hamil');assert '25.39' in page.locator('#inlineCalcs').inner_text();assert 'Obesitas I' in page.locator('#inlineCalcs').inner_text();page.locator('#nav [data-section=plan]').click();page.locator('[data-add=meds]').click();i=page.locator('[data-clinical-quantity]').count()-1;page.locator(f'#clinical-dispense-{i}').fill('10');page.locator(f'[data-path="e.meds.{i}.signaOther"]').fill('3 x 1 tablet');assert page.evaluate(f'signaText(E().meds[{i}])')=='S.3 x 1 tablet'
 page.locator('#nav [data-section=labs]').click();png=base64.b64decode('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+XJb8AAAAASUVORK5CYII=');page.locator('#attachmentInput').set_input_files({'name':'dummy.png','mimeType':'image/png','buffer':png});page.locator('[data-view-attachment]').wait_for();page.locator('[data-view-attachment]').first.click();page.click('#betaZoomIn');assert 'scale(1.25)' in page.locator('#imagePreview').get_attribute('style');page.click('#imageClose');assert page.evaluate('validSnapshot(snapshot())')
 assert not errors,errors;print('PASS: modules, Word ZIP, signa, ICD hierarchy, image viewer, UI checks');b.close()
