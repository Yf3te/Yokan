import { NextRequest, NextResponse } from 'next/server'
import { promises as fs } from 'fs'
import path from 'path'

export const runtime = 'nodejs'

// 使用相对路径：当前 Next.js 应用目录通常为 H:\Yokan\yokantest
// 目标文件位于兄弟目录 yokantest2/data/global-config.json
const CONFIG_ABSOLUTE_PATH = path.resolve(process.cwd(), '..', 'yokantest2', 'data', 'global-config.json')

async function readJson(filePath: string): Promise<any> {
	try {
		const content = await fs.readFile(filePath, 'utf-8')
		return JSON.parse(content || '{}')
	} catch (e: any) {
		if (e && (e.code === 'ENOENT' || e.code === 'ENOTDIR')) {
			return {}
		}
		throw e
	}
}

async function writeJson(filePath: string, data: any) {
	const dir = path.dirname(filePath)
	await fs.mkdir(dir, { recursive: true })
	const content = JSON.stringify(data, null, 2)
	await fs.writeFile(filePath, content, 'utf-8')
}

export async function GET() {
	try {
		const config = await readJson(CONFIG_ABSOLUTE_PATH)
		const subsidiary = config.subsidiary || {}

		const tianyancha = subsidiary.tianyancha || {}
		const aiqicha = subsidiary.aiqicha || {}
		// 兼容 riskbird/fengbird 命名
		const riskbird = subsidiary.riskbird || subsidiary.fengbird || {}

		const status = {
			tianyancha_configured: Boolean(tianyancha.cookie || tianyancha.token),
			aiqicha_configured: Boolean(aiqicha.cookie || aiqicha.token),
			riskbird_configured: Boolean(riskbird.cookie || riskbird.token),
		}

		return NextResponse.json({
			success: true,
			status,
			configs: {
				tianyancha: { cookie: tianyancha.cookie || tianyancha.token || '', tycid: tianyancha.tycid || '', base_url: tianyancha.base_url || '' },
				aiqicha: { cookie: aiqicha.cookie || aiqicha.token || '', base_url: aiqicha.base_url || '' },
				riskbird: {
					cookie: riskbird.cookie || riskbird.token || '',
					base_url: riskbird.base_url || '',
				},
			},
		})
	} catch (error: any) {
		return NextResponse.json({ success: false, message: error?.message || '读取配置失败' }, { status: 500 })
	}
}

export async function POST(request: NextRequest) {
	try {
		const payload = await request.json()
		const config = await readJson(CONFIG_ABSOLUTE_PATH)

		config.subsidiary = {
			...config.subsidiary,
			tianyancha: {
				...(config.subsidiary?.tianyancha || {}),
				cookie: payload?.tianyancha?.cookie ?? payload?.tianyancha_cookie ?? payload?.tianyancha?.token ?? payload?.tianyancha_token ?? '',
				tycid: payload?.tianyancha?.tycid ?? payload?.tianyancha_tycid ?? '',
				base_url: payload?.tianyancha?.base_url ?? payload?.tianyancha_base_url ?? '',
			},
			aiqicha: {
				...(config.subsidiary?.aiqicha || {}),
				cookie: payload?.aiqicha?.cookie ?? payload?.aiqicha_cookie ?? payload?.aiqicha?.token ?? payload?.aiqicha_token ?? '',
				base_url: payload?.aiqicha?.base_url ?? payload?.aiqicha_base_url ?? '',
			},
			riskbird: {
				...(config.subsidiary?.riskbird || config.subsidiary?.fengbird || {}),
				cookie:
					payload?.riskbird?.cookie ??
					payload?.riskbird_cookie ??
					payload?.fengbird?.cookie ??
					payload?.fengbird_cookie ??
					payload?.riskbird?.token ??
					payload?.riskbird_token ??
					'',
				base_url:
					payload?.riskbird?.base_url ??
					payload?.riskbird_base_url ??
					payload?.fengbird?.base_url ??
					payload?.fengbird_base_url ??
					'',
			},
		}

		await writeJson(CONFIG_ABSOLUTE_PATH, config)

		return NextResponse.json({ success: true, message: '配置已保存' })
	} catch (error: any) {
		return NextResponse.json({ success: false, message: error?.message || '保存配置失败' }, { status: 500 })
	}
}


