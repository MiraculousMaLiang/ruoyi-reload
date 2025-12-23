package com.ruoyi.framework.config;

import cn.dev33.satoken.context.SaHolder;
import cn.dev33.satoken.filter.SaServletFilter;
import cn.dev33.satoken.interceptor.SaInterceptor;
import cn.dev33.satoken.router.SaRouter;
import cn.dev33.satoken.stp.StpUtil;
import cn.dev33.satoken.util.SaResult;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

/**
 * Sa-Token配置类
 */
@Configuration
public class SaTokenConfig implements WebMvcConfigurer {

    /**
     * 注册Sa-Token拦截器
     */
    @Override
    public void addInterceptors(InterceptorRegistry registry) {
        // 注册Sa-Token拦截器,打开注解式鉴权功能
        registry.addInterceptor(new SaInterceptor(handle -> {
            // 指定一条match规则
            SaRouter
                    .match("/**")    // 拦截所有路由
                    .notMatch(        // 排除不需要登录的路径
                            "/user/login",           // 登录接口
                            "/user/register",        // 注册接口
                            "/doc.html",             // Knife4j文档
                            "/swagger-resources/**", // Swagger资源
                            "/v3/api-docs/**",       // OpenAPI文档
                            "/webjars/**",           // webjars
                            "/favicon.ico",          // 图标
                            "/error"                 // 错误页面
                    )
                    .check(r -> StpUtil.checkLogin());  // 校验登录状态
        })).addPathPatterns("/**");
    }

    /**
     * 注册Sa-Token全局过滤器（必须！解决上下文处理器问题）
     */
    @Bean
    public SaServletFilter getSaServletFilter() {
        return new SaServletFilter()
                // 拦截所有path
                .addInclude("/**")
                // 放行的path
                .addExclude("/favicon.ico", "/webjars/**", "/error")
                // 认证函数：每次请求执行
                .setAuth(obj -> {
                    // 登录认证 -- 与拦截器保持一致的排除路径
                    SaRouter.match("/**")
                            .notMatch(
                                    "/user/login",
                                    "/user/register",
                                    "/vegetable/list",
                                    "/vegetable/**",
                                    "/doc.html",
                                    "/swagger-resources/**",
                                    "/v3/api-docs/**",
                                    "/webjars/**",
                                    "/favicon.ico",
                                    "/error"
                            )
                            .check(r -> StpUtil.checkLogin());
                })
                // 异常处理函数
                .setError(e -> {
                    return SaResult.error(e.getMessage());
                });
    }
}
