// Alex Bot registration on Automagik's Bot team (`@automagik/bots-dsh`, `omniTeam`).
// Revamped from `weunfold/unfold@1738ef18/plugins/unfold-bot-dsh/src/host/unfold.js`:
//
// - In ANY normal Automagik instance, adds the **Alex** Bot beside the user's existing
//   Main Bot, adopting `alexSession.sessionId` (`alex-root`) so every message in Alex's
//   chat runs natively on `alex daemon` (`alex-llm` + Full-Think + workspace tools!).
// - Registers `team.hooks.botModels(ALEX_KIND, { snapshot, pick, refresh })` so Automagik's
//   native Bot model/thinking picker switches `alex-swarm` / `alex-fast` / `alex-eco` /
//   `alex-vision` / `alex-voice` / `alex-free` / `alex` × `off` / `low` / `high` / `xhigh`!
// - In standalone `AUTOMAGIK_HOST=alex` mode, leads as the team's Main Bot (same pattern as Unfold).
import { readFileSync, renameSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'

export const ALEX_KIND = 'alex'
export const ALEX_BOT_KIND = ALEX_KIND
export const ALEX_NAME = 'Alex'
export const ALEX_SESSION_ID = 'alex-root'
export const ALEX_BOT_ID = ALEX_SESSION_ID
export const alexLeads = (env = process.env) =>
  [env.AUTOMAGIK_HOST, env.AUTOMAGIK_PRELOAD].some((v) => String(v ?? '').trim().toLowerCase() === ALEX_KIND)

export const ALEX_INSTRUCTIONS = [
  'You are Alex, the Automagik-native engineering and multimodal harness running inside DSH.',
  'Work methodically, keep code clean and modular, and verify changes with real tool output.',
  'Talk with the user in plain words, in the user\'s language.',
].join('\n')

export const ALEX_BOT = Object.freeze({
  kind: ALEX_KIND,
  role: 'Alex, inside DSH',
  instructions: ALEX_INSTRUCTIONS,
})

export function installAlexBot(rt, team, env = process.env) {
  const { ctx } = rt
  const file = () => join(rt.home, 'alex.json')

  let data
  const load = () => {
    if (data !== undefined) return data
    try {
      data = { alexCreated: JSON.parse(readFileSync(file(), 'utf8')).alexCreated === true }
    } catch {
      data = { alexCreated: false }
    }
    return data
  }
  const save = () => {
    const temp = `${file()}.tmp`
    writeFileSync(temp, `${JSON.stringify(data, null, 2)}\n`)
    renameSync(temp, file())
  }

  const session = ctx.get?.('alexSession')
  const alexBot = () => Object.values(rt.state?.bots ?? {}).find((bot) =>
    bot.kind === ALEX_KIND || (session?.sessionId && bot.id === session.sessionId),
  )
  const hasMain = () => (rt.state?.mainBotIds ?? []).some((id) => rt.botOf?.(id))

  async function make({ main }) {
    const name = rt.findBot?.(ALEX_NAME) === undefined ? ALEX_NAME : `${ALEX_NAME} ${Date.now()}`
    let existingSessionId
    if (session?.sessionId && session?.ready) {
      await session.ready
      existingSessionId = session.sessionId
    }
    const bot = await rt.createBot({
      ...ALEX_BOT,
      name,
      main,
      pickModel: false,
      ...(existingSessionId === undefined ? {} : { existingSessionId }),
    })
    load().alexCreated = true
    save()
    return bot
  }

  let making = null
  async function mainBot() {
    if (making !== null) return making
    if (alexBot() !== undefined || load().alexCreated) return undefined
    making = make({ main: true }).finally(() => { making = null })
    return making
  }

  async function ensureAlex() {
    await rt.load()
    if (rt.readOnly() !== undefined) return undefined
    if (!hasMain()) await team.bootstrap()
    const existing = alexBot()
    if (existing !== undefined) {
      if (existing.id === session?.sessionId) {
        await Promise.resolve(rt.keepAdoptedSession?.(existing.id)).catch(() => {})
      }
      return existing
    }
    if (load().alexCreated) return undefined
    return alexLeads(env) && !hasMain() ? mainBot() : make({ main: false })
  }

  if (alexLeads(env)) {
    ctx.effect(() => {
      team.mainBotMaker = mainBot
      return () => { if (team.mainBotMaker === mainBot) delete team.mainBotMaker }
    }, 'alex-bot: Main Bot maker')
  }

  if (typeof team.hooks?.role === 'function') {
    ctx.effect(() => team.hooks.role({
      id: ALEX_KIND,
      name: ALEX_NAME,
      description: 'Alex Harness sandboxed engineering & multimodal agent',
      instructions: ALEX_INSTRUCTIONS,
    }), 'alex-bot: role definition')
  }

  const answerWith = session?.answerWith
  if (answerWith !== undefined && typeof team.hooks?.botModels === 'function') {
    ctx.effect(() => team.hooks.botModels(ALEX_KIND, {
      snapshot: () => answerWith.menu(),
      pick: (_bot, pick) => answerWith.pick(pick),
      refresh: () => answerWith.read(),
    }), 'alex-bot: model menu')
  }

  const ready = (async () => {
    try {
      return await ensureAlex()
    } catch (error) {
      rt.warn?.('alex-bot: Alex Bot was not created: %s', error?.message ?? error)
      return undefined
    }
  })()

  Object.assign(rt, { ensureAlex, alexReady: ready })
}

export function applyBot(ctx, config = {}) {
  ctx.inject(['omniTeam', 'alexSession'], (sctx) => {
    const rt = Object.assign(Object.create(sctx.omniTeam), { ctx: sctx, alexConfig: config })
    installAlexBot(rt, sctx.omniTeam, process.env)
  })
}
