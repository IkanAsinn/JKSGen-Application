import { base64, createKeystore, problem, strongPassword } from './keystore.js'

const $ = id => document.getElementById(id)
const fields = ['name', 'alias', 'password', 'years']
let made = null      // what was created: { base64, password, alias }
let links = []       // object URLs to release
let saved = false    // whether the .jks was downloaded

function fail(id, message) {
  for (const f of fields) {
    $(`${f}-error`).textContent = f === id ? message : ''
    $(f).toggleAttribute('aria-invalid', f === id)
  }
  if (id) $(id).focus()
}

function offer(id, filename, data, type) {
  const url = URL.createObjectURL(new Blob([data], { type }))
  links.push(url)
  $(id).href = url
  $(id).download = filename
}

function clear() {
  links.forEach(url => URL.revokeObjectURL(url))
  links = []
  made = null
  saved = false
  for (const id of ['base64', 'password', 'alias', 'sha256', 'sha1', 'until']) $(`out-${id}`).textContent = ''
  for (const id of ['save-jks', 'save-text']) $(id).removeAttribute('href')
  $('copied').textContent = ''
  $('result').hidden = true
  $('form').hidden = false
  $('form').reset()
  $('password').value = strongPassword()
}

$('form').addEventListener('submit', async event => {
  event.preventDefault()
  if ($('create').disabled) return
  const input = {
    name: $('name').value, alias: $('alias').value.trim(), password: $('password').value,
    days: Math.round(Number($('years').value) * 365.25),
  }
  const wrong = problem(input)
  fail(...(wrong ?? [null, '']))
  if (wrong) return
  $('create').disabled = true
  $('status').textContent = 'Creating the key. This can take up to a minute on a phone.'
  try {
    const result = await createKeystore(input)
    made = { base64: base64(result.file), password: input.password, alias: input.alias }
    offer('save-jks', `${input.alias}.jks`, result.file, 'application/octet-stream')
    offer('save-text', `${input.alias}-base64.txt`, made.base64, 'text/plain')
    $('out-base64').textContent = `${made.base64.slice(0, 24)}… (${made.base64.length} characters)`
    $('out-password').textContent = made.password
    $('out-alias').textContent = made.alias
    $('out-sha256').textContent = result.sha256
    $('out-sha1').textContent = result.sha1
    $('out-until').textContent = result.until.toLocaleDateString('en', { dateStyle: 'long' })
    $('form').hidden = true
    $('result').hidden = false
    $('done').focus()
    $('status').textContent = ''
  } catch (error) {
    $('status').textContent = `The keystore could not be created: ${error.message || error.name}`
  } finally {
    $('create').disabled = false
  }
})

$('alias').addEventListener('input', () => { $('alias').value = $('alias').value.toLowerCase() })
$('renew').addEventListener('click', () => { $('password').value = strongPassword() })
$('hide').addEventListener('click', () => {
  const hide = $('password').type === 'text'
  $('password').type = hide ? 'password' : 'text'
  $('hide').textContent = hide ? 'Show' : 'Hide'
  $('hide').setAttribute('aria-pressed', String(hide))
})
$('save-jks').addEventListener('click', () => { saved = true })
$('again').addEventListener('click', () => {
  if (saved || confirm('You have not downloaded the .jks file. Clear it anyway?')) { clear(); $('name').focus() }
})
$('secrets').addEventListener('click', async event => {
  const what = event.target.dataset.copy
  if (!what || !made) return
  try {
    await navigator.clipboard.writeText(made[what])
    $('copied').textContent = `Copied ${event.target.parentElement.querySelector('dt').textContent}.`
  } catch {
    $('copied').textContent = 'Copying was blocked. Use the downloaded file or select the text.'
  }
})
addEventListener('beforeunload', event => { if (made && !saved) event.preventDefault() })

if (globalThis.crypto?.subtle) $('password').value ||= strongPassword()
else { $('unsupported').hidden = false; $('create').disabled = true }
