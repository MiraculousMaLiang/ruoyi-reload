package com.ruoyi.common.utils;

import cn.dev33.satoken.exception.NotLoginException;
import cn.dev33.satoken.stp.StpUtil;
import com.ruoyi.common.core.domain.model.LoginUser;
import com.ruoyi.common.exception.ServiceException;
import org.springframework.http.HttpStatus;

/**
 * Sa-Token 安全工具类
 */
public class SecurityUtils {

    /**
     * 获取当前登录用户ID
     */
    public static Long getUserId() {
        try {
            return StpUtil.getLoginIdAsLong();
        } catch (NotLoginException e) {
            throw new ServiceException("用户未登录");
        }
    }

    /**
     * 获取当前登录用户信息
     */
    public static LoginUser getLoginUser() {
        try {
            Object userObj = StpUtil.getSession().get("loginUser");
            if (userObj != null) {
                return (LoginUser) userObj;
            }
            throw new ServiceException("获取用户信息失败");
        } catch (NotLoginException e) {
            throw new ServiceException("用户未登录");
        }
    }

}
